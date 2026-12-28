// The workspace indexes by absolute name, while open descriptors point at
// stable entries. Preflight the complete move before changing any local name.
static void move_prefix(char *name, size_t skip, const char *dest, size_t len) {
    memmove(name + len, name + skip, strlen(name + skip) + 1);
    memcpy(name, dest, len);
}

// Rename preserves the inode's label. Restorecon must still use the actual
// old label and pass policy checks. A private inode cannot become a bundle
// publication through a later rename (including an ancestor rename).
static void index_moved_file(unsigned index) {
    workspace_index(index);
    struct file *file = &params[index].file;
    if ((file->mode >> 12) == 8 && !hub_bundle_path(file->path))
        params[index].private_file = 1;
    publish_bundle(file, 0);
}

// RENAME_EXCHANGE for regular workspace files. The guest gate protects
// the local name index. Commit the shared registry before touching local
// names so a failed RPC cannot leave a half-exchange in this runner.
static int exchange_workspace(struct file *a, struct file *b, const char *path, const char *dest) {
    if (!b)
        return -ENOENT;
    if (a == b)
        return 0;
    if ((a->mode >> 12) != 8 || (b->mode >> 12) != 8 ||
        hub_bundle_path(path) || hub_bundle_path(dest) ||
        workspace_param_path(path) || workspace_param_path(dest))
        return -EOPNOTSUPP;
    int i = param_index(a), j = param_index(b);
    if (i < 0 || j < 0)
        return -EINVAL;
    if (retained_name(path) != retained_name(dest))
        return -EXDEV;
    int rc = 0;
    if (retained_name(path)) {
        struct workspace_record record = {0};
        strcpy(record.path, path);
        rc = hub_workspace(WS_EXCHANGE, &record, dest, NULL, NULL);
    } else if (params[i].ws_shared || params[j].ws_shared) {
        if (!params[i].ws_shared || !params[j].ws_shared)
            return -ENOENT;
        rc = hub_wsfile_exchange(path, dest);
    }
    if (rc)
        return rc;
    unsigned ca = ++move_cookie;
    if (!ca)
        ca = ++move_cookie;
    if (!++move_cookie)
        ++move_cookie;
    notify_change(a, I_MOVED_FROM, ca);
    notify_change(b, I_MOVED_FROM, move_cookie);
    workspace_unindex(a);
    workspace_unindex(b);
    strcpy(params[i].path, dest);
    strcpy(params[j].path, path);
    workspace_index(i);
    workspace_index(j);
    notify_change(a, I_MOVED_TO, ca);
    notify_change(b, I_MOVED_TO, move_cookie);
    notify_change(a, I_MOVE_SELF, 0);
    notify_change(b, I_MOVE_SELF, 0);
    return 0;
}

static int move_workspace(struct file *node, struct file *old, const char *path, const char *dest, int exclusive) {
    int dir = (node->mode >> 12) == 4, shared_move = 0;
    if (old && ((old->mode >> 12) == 4) != dir)
        return dir ? -20 : -21;
    size_t skip = strlen(path), len = strlen(dest);
    if (dir && below(dest, path))
        return -22;
    if (dir) {
        if (below(fs_view->cwd, path) && strlen(fs_view->cwd + skip) + len >= sizeof fs_view->cwd)
            return -36;
        for (unsigned i = 0; i < workspace_limit; ++i) {
            const char *name = params[i].path;
            if (below(name, dest) && name[len])
                return -39;
            // The hub's regular file registry moves exact paths only.
            // Keep local descendants live before changing their lookup keys.
            if (params[i].cold_koid && below(name, path)) {
                int rc = ws_restore(i);
                if (rc == -ENOENT)
                    continue;
                if (rc)
                    return rc;
            }
            if (below(name, path) && len + strlen(name + skip) >= sizeof params[i].path)
                return -36;
        }
        int rc = change_shared_directory(path, dest, exclusive, &shared_move);
        if (rc)
            return rc;
    }
    int moved = workspace_change(node, dest);
    if (moved)
        return moved;
    int rekeyed = 0;
#ifdef FL_CORE_IMAGES
    int src = param_index(node);
    if (!dir && !old && src >= 0 && params[src].published && !params[src].private_file &&
        !params[src].publication_resized && hub_bundle_path(path) && hub_bundle_path(dest) &&
        installer_label_subject()) {
        int writer = 0;
        FOR_OPEN_FD(int, fd, 0)
            if (handles[fd].file == node && (handles[description(fd)].flags & 3)) {
                writer = 1;
                break;
            }
        if (!writer) {
            int rc = hub_bundle_move(path, dest, params[src].vmo, node->size, node->mode, params[src].label);
            if (rc && rc != -ESTALE && !(rc == -EEXIST && !exclusive))
                return rc;
            rekeyed = !rc;
            static unsigned moves[2];
            unsigned n = ++moves[rekeyed];
            if (!(n & (n - 1))) {
                char line[96];
                snprintf(line, sizeof line, "FL_BUNDLE_MOVE retained=%d rc=%d n=%u\n", rekeyed, rc, n);
                zx_debug_write(line, strlen(line));
            }
        }
    }
#endif
    if (!++move_cookie)
        move_cookie++;
    notify_change(node, I_MOVED_FROM, move_cookie);
    if (old) {
        notify_change(old, I_DELETE_SELF, 0);
        publish_bundle(old, 1);
        hmfs_deleted(old, 1);
        workspace_unindex(old);
        ((char *)old->path)[0] = 0;
        release_unlinked(old);
    }
    if (dir) {
        if (fl_fanotify_mask())
            hub_fan(HF_MOVE, 0, 0, 0, path, dest, NULL, NULL);
        for (unsigned i = 0; i < workspace_limit; ++i) {
            if (!below(params[i].path, path))
                continue;
            // PID 1 already moved published slots atomically. Republishing
            // would retire the old native object and lose its verity state.
            int retained = shared_move && params[i].published;
            if (!retained)
                publish_bundle(&params[i].file, 1);
            params[i].registered = 0;
            workspace_unindex(&params[i].file);
            move_prefix(params[i].path, skip, dest, len);
            if (retained)
                workspace_index(i);
            else
                index_moved_file(i);
            publish_dir(&params[i].file);
        }
        if (below(fs_view->cwd, path))
            move_prefix(fs_view->cwd, skip, dest, len);
    } else {
        if (!rekeyed)
            publish_bundle(node, 1);
        params[param_index(node)].registered = 0;
        workspace_unindex(node);
        strcpy((char *)node->path, dest);
        if (rekeyed)
            workspace_index(param_index(node));
        else
            index_moved_file(param_index(node));
    }
    notify_change(node, I_MOVED_TO, move_cookie);
    notify_change(node, I_MOVE_SELF, 0);
    return 0;
}
