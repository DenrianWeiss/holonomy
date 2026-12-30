// SPDX-License-Identifier: GPL-2.0-only
// Called with the file gate held. Each pathname owns a duplicate of the
// same resizable VMO. The registry commits the second directory entry
// only if the first name still refers to that inode.
static int ws_same_file(const struct file *a, const struct file *b) {
    if (a == b)
        return 1;
    int i = param_index(a), j = param_index(b);
    if (i < 0 || j < 0 || !params[i].ws_shared || !params[j].ws_shared)
        return 0;
    zx_info_handle_basic_t x, y;
    return !zx_object_get_info(params[i].vmo, ZX_INFO_HANDLE_BASIC, &x, sizeof x, NULL, NULL) &&
           !zx_object_get_info(params[j].vmo, ZX_INFO_HANDLE_BASIC, &y, sizeof y, NULL, NULL) &&
           x.koid == y.koid;
}

static long ws_linkat(char *path, const uint64_t *x) {
    if (x[4] & ~(0x400UL | 0x1000UL))
        return -EINVAL;
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    char dest[512];
    int tail, slash;
    int rc = pathname_suffix(path, x[1], &tail);
    if (!rc)
        rc = pathname_suffix(dest, x[3], &slash);
    if (rc)
        return rc;
    const struct file *src = NULL;
    if (!*path && (x[4] & 0x1000)) {
        if (!(caps & 4))
            return -ENOENT;
        src = by_fd((int)x[0]);
        if (!src)
            return -EBADF;
        if (!src->path || !*src->path || strlen(src->path) >= 512)
            return -ENOENT;
        strcpy(path, src->path);
    } else {
        rc = resolve_at((int)x[0], path);
        if (!rc)
            rc = expand_links(path, !!(x[4] & 0x400) || tail);
        if (rc)
            return rc;
        src = workspace_lookup(path, &rc);
        if (!src && !rc)
            src = import_wsfile_result(path, &rc);
        if (!src && !rc)
            src = lookup_link(path);
        if (!src)
            return rc ? rc : -ENOENT;
    }
    if (src->mode >> 12 == 4)
        return -EPERM;
    if (tail)
        return -ENOTDIR;
    rc = resolve_at((int)x[2], dest);
    if (!rc)
        rc = expand_links(dest, 0);
    if (rc)
        return rc;
    if (storage_child(path) != storage_child(dest) || shm_pool(path) != shm_pool(dest))
        return -EXDEV;
    if (lookup_link(dest) || lookup(dest) || workspace(dest, 0))
        return -EEXIST;
    if (slash)
        return -ENOENT;
    int i = param_index(src);
    if (i < 0)
        return -EROFS;
    if ((src->mode >> 12) != 8 || !params[i].registered || !params[i].vmo ||
        !wsfile_shareable(path) || !wsfile_shareable(dest))
        return -EOPNOTSUPP;
    if (uid != params[i].uid && !(caps & 8) &&
        ((src->mode & 04000) || ((src->mode & 02010) == 02010) ||
         access_node(src, 6, 0x200)))
        return -EPERM;
    if ((rc = access_node(src, 0, 0x200)) || (rc = storage_parent(dest)))
        return rc;
    char parent[512];
    strcpy(parent, dest);
    *strrchr(parent, '/') = 0;
    const struct file *dir = workspace(parent, 0);
    if (!dir)
        dir = lookup(parent);
    if (dir && (rc = access_node(dir, 3, 0x200)))
        return rc;
    zx_handle_t vmo;
    if (zx_handle_duplicate(params[i].vmo, ZX_RIGHT_SAME_RIGHTS, &vmo))
        return -EMFILE;
    struct file *alias = workspace_result(dest, WS_IMPORT, &rc);
    if (!alias) {
        zx_handle_close(vmo);
        return rc ? rc : -ENOSPC;
    }
    int j = param_index(alias);
    params[j].vmo = vmo;
    struct hub_wsfile inode;
    rc = hub_wsfile_inode(path, vmo, dest, &inode);
    if (rc < 0) {
        workspace_unindex(alias);
        params[j].path[0] = 0;
        release_unlinked(alias);
        return rc;
    }
    params[j].uid = inode.uid;
    params[j].gid = inode.gid;
    params[j].times = params[i].times;
    params[j].project = params[i].project;
    memcpy(params[j].label, inode.label, sizeof params[j].label);
    params[j].registered = params[j].ws_shared = 1;
    alias->mode = inode.mode;
    ws_shared_refresh(alias);
    ws_touch(j);
    notify_change(alias, I_CREATE, 0);
    notify_change(src, I_ATTRIB, 0);
    return 0;
}
