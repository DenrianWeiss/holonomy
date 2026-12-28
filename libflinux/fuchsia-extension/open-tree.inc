// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 fs/namespace.c open_tree and open_detached_copy. The descriptor
// holds a namespace location independently from the underlying file node.
// A clone owns its mount records until attached or the last alias closes.
struct guest_mount_file {
    unsigned refs, count, prefix;
    struct guest_mount_ns *view;
    struct guest_mount_file *next;
    uint64_t mount_id;
    char key[512];
    struct guest_bind tree[];
};
static struct guest_mount_file *mount_files;
static uint64_t next_mount_id;

static struct guest_mount_file *mount_file_detached(int fd) {
    struct guest_mount_file *f = (unsigned)fd < MAXFD ? handles[fd].mount_file : NULL;
    return f && f->count ? f : NULL;
}

static int detached_mount_busy(const char *path) {
    for (struct guest_mount_file *f = mount_files; f; f = f->next)
        for (unsigned i = 0; i < f->count; ++i)
            if (below(f->tree[i].source, path))
                return 1;
    return 0;
}

static void mount_file_dup(int fd, int target) {
    struct guest_mount_file *f = handles[fd].mount_file;
    if (f) {
        ++f->refs;
        handles[target].mount_file = f;
    }
}

static void mount_file_close(int fd) {
    struct guest_mount_file *f = handles[fd].mount_file;
    handles[fd].mount_file = NULL;
    if (--f->refs)
        return;
    struct guest_mount_file **p = &mount_files;
    while (*p != f)
        p = &(*p)->next;
    *p = f->next;
    mount_ns_release(f->view);
    free(f);
}

static int mount_file_bad_op(long nr, const uint64_t *x) {
    // O_PATH permits metadata queries, duplication and directory-relative
    // operations. Never expose an underlying readable/writable descriptor.
    switch (nr) {
    case FL_read: case FL_readv: case FL_pread64: case FL_preadv: case FL_preadv2:
    case FL_write: case FL_writev: case FL_pwrite64: case FL_pwritev: case FL_pwritev2:
    case FL_ioctl: case FL_getdents64: case FL_lseek: case FL_ftruncate:
    case FL_fsync: case FL_fdatasync: case FL_flock: case FL_fchmod: case FL_fchown:
    case FL_fsetxattr: case FL_fgetxattr: case FL_flistxattr: case FL_fremovexattr:
    case FL_fallocate: case FL_sync_file_range: case FL_copy_file_range: case FL_sendfile:
        return 1;
    case FL_fcntl:
        return x[1] != 0 && x[1] != 1 && x[1] != 2 && x[1] != 3 && x[1] != 1030;
    default:
        return 0;
    }
}

// Look up a live mount by its stable identity. A newly attached tree at
// the same name must not be mistaken for a previously opened mount.
static int mount_file_base(const struct guest_mount_file *f, char base[512]) {
    if (f->view != fs_view)
        return -18;
    const char *key = f->key;
    char joined[512];
    if (f->mount_id) {
        const struct guest_bind *m = NULL;
        for (unsigned i = 0; i < fs_view->mount_count; ++i)
            if (fs_view->mounts[i].mount_id == f->mount_id) {
                m = &fs_view->mounts[i];
                break;
            }
        if (!m || covering_mount(m->target, 0) != m)
            return -116;
        key = m->target;
        if (f->prefix) {
            // Preserve the opened directory below the mount after MS_MOVE.
            if (strlen(key) + strlen(f->key + f->prefix) >= sizeof joined)
                return -36;
            strcpy(joined, key);
            strcat(joined, f->key + f->prefix);
            if (covering_mount(joined, 0) != m)
                return -116;
            key = joined;
        }
    } else if (!f->count && covering_mount(key, 0))
        return -116;
    if (*fs_view->root && !below(key, fs_view->root))
        return -13;
    key += strlen(fs_view->root);
    strcpy(base, *key ? key : "/");
    return 0;
}

static int mount_file_resolve(const struct guest_mount_file *f, char path[512]) {
    if (!f)
        return resolve_mount(path);
    for (unsigned i = f->count; i-- > 0;)
        if (below(path, f->tree[i].target))
            return map_mount(path, &f->tree[i]);
    return -18;
}

static long guest_open_tree(const uint64_t *x) {
    unsigned flags = x[2], clone = flags & 1, recurse = flags & 0x8000;
    if ((flags & ~0x89901U) || (recurse && !clone))
        return -22;
    if (clone && !guest_mount_capable())
        return -1;
    int fd = 3, end = (int)guest_nofile_limit();
    fd = fd_find(fd, 0);
    if (fd >= end)
        return -24;
    char path[512], backing[512];
    enum mount_path_type kind;
    int rc = mount_at_path(path, x[0], x[1], flags & 0x1000, !(flags & 0x100), &kind);
    if (rc)
        return rc;
    if (kind != MOUNT_ABSOLUTE && mount_file_detached((int)x[0]))
        return -95;
    strcpy(backing, path);
    if ((rc = resolve_mount(backing)))
        return rc;
    const struct file *node = mount_source(backing, 1);
    if (!node)
        return workspace(backing, 0) || lookup_link(backing) ? -95 : -2;
    struct guest_bind *at = covering_mount(path, 0);
    unsigned capacity = clone ? (recurse ? fs_view->mount_count + 1 : 1) : 0;
    struct guest_mount_file *f = calloc(1, sizeof *f + capacity * sizeof *f->tree);
    if (!f)
        return -12;
    strcpy(f->key, path);
    if (clone) {
        rc = copy_bind_tree(path, path, 0, recurse, f->tree, capacity, &f->count, 0);
        if (!rc)
            for (unsigned i = 0; i < f->count; ++i)
                if (f->tree[i].group) {
                    // An anonymous copy has no live master or peer link.
                    rc = -95;
                    break;
                }
        if (rc) {
            free(f);
            return rc;
        }
    } else if (at) {
        if (!at->mount_id)
            at->mount_id = ++next_mount_id;
        f->mount_id = at->mount_id;
        if (strcmp(at->target, path))
            f->prefix = strlen(at->target);
    }
    f->refs = 1;
    f->view = mount_ns_retain();
    f->next = mount_files;
    mount_files = f;
    handles[fd].mount_file = f;
    fd_set_file(fd, node);
    handles[fd].flags = 0x200000;
    handles[fd].cloexec = !!(flags & 0x80000);
    return fd;
}

static int detached_propagation(struct guest_mount_file *f, const char *target,
                                uint64_t type, int recurse) {
    for (unsigned i = f->count; i-- > 0;) {
        struct guest_bind *at = &f->tree[i];
        if (strcmp(at->target, target))
            continue;
        for (unsigned j = i; j < f->count; ++j) {
            struct guest_bind *m = &f->tree[j];
            if (j != i && (!recurse || !mount_descendant(at, m)))
                continue;
            // Allocate the actual group number when the tree is attached.
            m->group = type == (1UL << 20);
            m->unbindable = type == (1UL << 17);
        }
        return 0;
    }
    return -22;
}

static long attach_mount_file(struct guest_mount_file *f, char target[512], unsigned flags) {
    if (flags & 0x100)
        return -22;
    if (!storage_child(target))
        return -30;
    if (flags & 0x200)
        return -95;
    struct guest_bind *at;
    unsigned parent;
    int rc = mount_key(target, &parent, &at);
    if (rc)
        return rc;
    if (parent)
        return -95;
    if ((rc = bind_destination(target, 0)))
        return rc;
    unsigned count = fs_view->mount_count;
    if (f->count > sizeof fs_view->mounts / sizeof *fs_view->mounts - count)
        return -28;
    uint64_t available = ~mount_groups_used();
    for (unsigned i = 0; i < f->count; ++i) {
        const struct guest_bind *src = &f->tree[i];
        if (!mount_source(src->source, 0))
            return -116;
        const char *suffix = src->target + strlen(f->key);
        if (strlen(target) + strlen(suffix) >= sizeof src->target)
            return -36;
        struct guest_bind *m = &fs_view->mounts[count + i];
        *m = *src;
        if (m->group) {
            if (!available)
                return -28;
            m->group = 1 + __builtin_ctzll(available);
            available &= available - 1;
        }
        strcpy(m->target, target);
        strcpy(m->target + strlen(target), suffix);
    }
    f->mount_id = fs_view->mounts[count].mount_id = ++next_mount_id;
    fs_view->mount_count += f->count;
    f->count = 0;
    return 0;
}
