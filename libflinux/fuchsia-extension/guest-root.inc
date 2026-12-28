// Paths exposed to a guest are relative to its FS root. Mount keys stay in
// namespace coordinates and file nodes keep the backing provider's name.
const char *guest_fs_root(void) { return *fs_view->root ? fs_view->root : "/"; }
void snapshot_roots(struct guest_roots *out) {
    strcpy(out->root, fs_view->root);
    strcpy(out->old_root, fs_view->old_root);
    strcpy(out->put_old, fs_view->put_old);
}
int restore_roots(const struct guest_roots *in) {
    const char *fields[] = {in->root, in->old_root, in->put_old};
    for (unsigned i = 0; i < 3; ++i)
        if (!memchr(fields[i], 0, 512) || (*fields[i] && (*fields[i] != '/' ||
            strstr(fields[i], "/../") || strstr(fields[i], "//"))))
            return -22;
    if (*in->put_old && (!*in->root || !below(in->put_old, in->root)))
        return -22;
    strcpy(fs_view->root, in->root);
    strcpy(fs_view->old_root, in->old_root);
    strcpy(fs_view->put_old, in->put_old);
    return 0;
}
static int root_join(char dst[512], const char *root, const char *suffix) {
    size_t n = strlen(root);
    if (!strcmp(suffix, "/") && n)
        suffix = "";
    if (n + strlen(suffix) >= 512)
        return -36;
    memmove(dst + n, suffix, strlen(suffix) + 1);
    memcpy(dst, root, n);
    if (!*dst)
        strcpy(dst, "/");
    return 0;
}
// Reverse a directory descriptor only if it is reachable through this view.
// Verify the forward mapping to reject hidden layers and stale descriptors.
static int guest_logical_path(const char *backing_path, char out[512]) {
    const char *root = fs_view->root;
    if (!*root) {
        strcpy(out, backing_path);
        return 0;
    }
    for (unsigned i = fs_view->mount_count + 1; i-- > 0;) {
        char key[512], verify[512];
        if (i) {
            const struct guest_bind *m = &fs_view->mounts[i - 1];
            if (m->parent || !below(backing_path, m->source) ||
                root_join(key, m->target, backing_path + strlen(m->source)))
                continue;
        } else
            strcpy(key, backing_path);
        if (!below(key, root))
            continue;
        strcpy(verify, key);
        if (resolve_mount(verify) || strcmp(verify, backing_path))
            continue;
        const char *logical = key + strlen(root);
        strcpy(out, *logical ? logical : "/");
        return 0;
    }
    return -2;
}
static int logical_base(int dir, char base[512]) {
    if (dir == -100) {
        strcpy(base, fs_view->cwd);
        return *base ? 0 : -2;
    }
    const struct file *f = by_fd(dir);
    if (!f)
        return -9;
    if ((f->mode >> 12) != 4)
        return -20;
    if (handles[dir].mount_file)
        return mount_file_base(handles[dir].mount_file, base);
    return guest_logical_path(f->path, base);
}
// Resolve .. and absolute symlinks in the guest namespace before mapping
// the final component. In particular /../ cannot name the parent sandbox.
static int walk_root(int dir, char path[512], int follow, int translate) {
    if (!*path)
        return -2;
    if (strlen(path) >= 512)
        return -36;
    char todo[512], logical[512] = "", key[512];
    struct guest_mount_file *detached = *path == '/' ? NULL : mount_file_detached(dir);
    if (*path != '/') {
        int rc = logical_base(dir, logical);
        if (rc)
            return rc;
        if (!strcmp(logical, "/"))
            *logical = 0;
    }
    const char *pending = path;
    unsigned links = 0;
    while (*pending) {
        const char *p = pending;
        while (*p == '/')
            ++p;
        size_t len = strcspn(p, "/");
        if (!len)
            break;
        const char *rest = p + len;
        pending = rest;
        if (len == 2 && !strncmp(p, "..", 2)) {
            char *slash = strrchr(logical, '/');
            if (slash)
                *slash = 0;
        } else if (len != 1 || *p != '.') {
            size_t prefix = strlen(logical);
            if (prefix + len + 2 > sizeof logical)
                return -36;
            logical[prefix] = '/';
            memcpy(logical + prefix + 1, p, len);
            logical[prefix + 1 + len] = 0;
            int rc = root_join(key, fs_view->root, logical);
            if (rc || (rc = mount_file_resolve(detached, key)))
                return rc;
            const struct file *link = workspace_link(key);
            if (!link)
                link = lookup_link(key);
            if (link && link->mode >> 12 == 10 && (*rest || follow)) {
                if (++links > 40)
                    return -40;
                if (!link->size || !link->data)
                    return -2;
                size_t rlen = strlen(rest);
                if (link->size >= sizeof todo - rlen)
                    return -36;
                char next_todo[512];
                memcpy(next_todo, link->data, link->size);
                memcpy(next_todo + link->size, rest, rlen + 1);
                memcpy(todo, next_todo, link->size + rlen + 1);
                pending = todo;
                logical[link->data[0] == '/' ? 0 : prefix] = 0;
                continue;
            }
        }
    }
    int rc = root_join(path, fs_view->root, logical);
    if (rc || !translate)
        return rc;
    if (*fs_view->put_old && below(path, fs_view->put_old) &&
        strcmp(fs_view->root, fs_view->put_old)) {
        rc = root_join(path, fs_view->old_root, path + strlen(fs_view->put_old));
        if (rc)
            return rc;
    }
    return mount_file_resolve(detached, path);
}
static int guest_mount_path(int dir, char path[512]) {
    return walk_root(dir, path, 1, 0);
}
static int rooted_path(int dir, char path[512], int follow) {
    return walk_root(dir, path, follow, 1);
}
const struct file *guest_exec_lookup(const char *name) {
    if (!*fs_view->root)
        return lookup(name);
    char path[512];
    if (strlen(name) >= sizeof path)
        return NULL;
    strcpy(path, name);
    return rooted_path(-100, path, 1) ? NULL : lookup(path);
}
static int root_directory(uintptr_t input, char key[512]) {
    int rc = pathname(key, input);
    if (rc || (rc = guest_mount_path(-100, key)))
        return rc;
    char node[512];
    strcpy(node, key);
    if ((rc = resolve_mount(node)))
        return rc;
    const struct file *f = workspace(node, 0);
    if (!f)
        f = lookup(node);
    if (!f && storage_child(node))
        f = import_dir(node);
    return !f ? -2 : (f->mode >> 12) != 4 ? -20 : 0;
}
static int change_guest_root(long nr, uint64_t *x) {
    int pivot = nr == FL_pivot_root;
    if (pivot ? !guest_mount_capable() : !guest_chroot_capable())
        return -1;
    if (*fs_view->put_old)
        return -16;
    char root[512], old[512], cwd[512];
    int rc = root_directory(x[0], root);
    if (rc)
        return rc;
    if ((rc = root_join(cwd, fs_view->root, fs_view->cwd)))
        return rc;
    if (pivot) {
        if ((rc = root_directory(x[1], old)))
            return rc;
        struct guest_bind *at = covering_mount(root, 0);
        if (!at || at->group || strcmp(at->target, root) || !below(old, root) ||
            !strcmp(root, guest_fs_root()) || covering_mount(old, 0) != at)
            return -22;
        strcpy(fs_view->put_old, old);
        strcpy(fs_view->old_root, fs_view->root);
    }
    if (!strcmp(root, "/"))
        return 0;
    strcpy(fs_view->root, root);
    const char *relative = below(cwd, root) ? cwd + strlen(root) : "";
    strcpy(fs_view->cwd, *relative ? relative : "/");
    return 0;
}
static int detach_old_root(unsigned long flags) {
    if (!guest_mount_capable())
        return -1;
    if (flags & ~(2UL | 8UL))
        return -22;
    if (!(flags & 2))
        return -16;
    fs_view->old_root[0] = fs_view->put_old[0] = 0;
    return 0;
}
