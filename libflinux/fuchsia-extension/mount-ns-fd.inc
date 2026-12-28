// SPDX-License-Identifier: GPL-2.0-only
// The namespace file pins the live mount table, including mounts installed
// after open(2). Across Zircon processes fork carries a private snapshot.
static struct proc_mount_open *ns_file(const struct file *file) {
    if (!proc_mount_node(file))
        return NULL;
    struct proc_mount_open *o = (struct proc_mount_open *)file;
    return o->kind == PM_NS ? o : NULL;
}

static int guest_setns(long fd, unsigned type) {
    const struct file *file = by_fd(fd);
    if (!file)
        return -EBADF;
    struct proc_mount_open *o = ns_file(file);
    if (!o || (type && type != 0x20000))
        return -EINVAL;
    if (!guest_mount_capable() || !guest_chroot_capable())
        return -EPERM;
    // Linux 6.6 mntns_install (fs/namespace.c) resolves "/" in the target mount
    // namespace and applies it to both fs_struct->root and fs_struct->pwd.
    // Per-process root/cwd are never inherited from the sandbox being left.
    if (o->view != fs_view) {
        struct guest_mount_ns *view = calloc(1, sizeof *view);
        if (!view)
            return -ENOMEM;
        atomic_init(&view->refs, 1);
        view->inode = o->view->inode;
        view->mount_count = o->view->mount_count;
        memcpy(view->mounts, o->view->mounts,
               view->mount_count * sizeof *view->mounts);
        strcpy(view->cwd, "/");
        mount_ns_adopt(view);
    } else {
        strcpy(fs_view->cwd, "/");
        fs_view->root[0] = fs_view->old_root[0] = fs_view->put_old[0] = 0;
    }
    return 0;
}

struct ns_record {
    unsigned fd, flags, cloexec, first;
    unsigned mounts;
    uint64_t inode;
    char cwd[512];
    struct guest_roots roots;
};
static int ns_save(uint32_t v, uint64_t off) {
    uint64_t size = sizeof(unsigned);
    unsigned n = 0;
    FOR_OPEN_FD(unsigned, fd, 0) {
        struct proc_mount_open *o = ns_file(handles[fd].file);
        if (!o)
            continue;
        ++n;
        size += sizeof(struct ns_record) + o->view->mount_count * sizeof(struct guest_bind);
    }
    uint64_t current;
    if (size > UINT64_MAX - off || zx_vmo_get_size(v, &current) ||
        (current < off + size && zx_vmo_set_size(v, off + size)) ||
        zx_vmo_write(v, &n, off, sizeof n))
        return -ENOSPC;
    off += sizeof n;
    FOR_OPEN_FD(unsigned, fd, 0) {
        struct proc_mount_open *o = ns_file(handles[fd].file);
        if (!o)
            continue;
        struct guest_mount_ns *view = o->view;
        struct ns_record r = {.fd = fd, .flags = handles[fd].flags, .cloexec = handles[fd].cloexec,
                              .first = view == fs_view ? MAXFD : fd, .inode = view->inode};
        if (r.first == fd) {
            FOR_OPEN_FD(unsigned, prior, 0) {
                if (prior >= fd)
                    break;
                struct proc_mount_open *other = ns_file(handles[prior].file);
                if (other && other->view == view) {
                    r.first = prior;
                    break;
                }
            }
        }
        if (r.first == fd) {
            r.mounts = view->mount_count;
            strcpy(r.cwd, view->cwd);
            strcpy(r.roots.root, view->root);
            strcpy(r.roots.old_root, view->old_root);
            strcpy(r.roots.put_old, view->put_old);
        }
        if (zx_vmo_write(v, &r, off, sizeof r))
            return -ENOSPC;
        off += sizeof r;
        size_t len = r.mounts * sizeof(struct guest_bind);
        if (len && zx_vmo_write(v, view->mounts, off, len))
            return -ENOSPC;
        off += len;
    }
    return 0;
}

static int ns_restore(uint32_t v, uint64_t off) {
    unsigned n;
    if (zx_vmo_read(v, &n, off, sizeof n) || n > MAXFD)
        return -EINVAL;
    off += sizeof n;
    for (unsigned i = 0; i < n; ++i) {
        struct ns_record r;
        if (zx_vmo_read(v, &r, off, sizeof r) || r.fd >= MAXFD || handles[r.fd].file ||
            !r.inode || r.mounts > 256 || (r.first != r.fd && r.mounts))
            return -EINVAL;
        off += sizeof r;
        struct guest_mount_ns *view;
        if (r.first == r.fd) {
            if (r.cwd[511] || r.cwd[0] != '/' || r.roots.root[511] || r.roots.old_root[511] ||
                r.roots.put_old[511])
                return -EINVAL;
            view = calloc(1, sizeof *view);
            if (!view)
                return -ENOMEM;
            atomic_init(&view->refs, 1);
            view->mount_count = r.mounts;
            view->inode = r.inode;
            strcpy(view->cwd, r.cwd);
            strcpy(view->root, r.roots.root);
            strcpy(view->old_root, r.roots.old_root);
            strcpy(view->put_old, r.roots.put_old);
            size_t len = r.mounts * sizeof(struct guest_bind);
            if (len && zx_vmo_read(v, view->mounts, off, len)) {
                free(view);
                return -EINVAL;
            }
            off += len;
            for (unsigned j = 0; j < r.mounts; ++j) {
                struct guest_bind *m = &view->mounts[j];
                if (m->source[511] || m->target[511] || m->source[0] != '/' || m->target[0] != '/' ||
                    m->parent > 64 || m->group > 64 || m->unbindable > 1 || m->mount_kind > GM_EXT4) {
                    free(view);
                    return -EINVAL;
                }
            }
        } else {
            if (r.first == MAXFD) {
                view = fs_view;
                view->inode = r.inode;
            } else {
                struct proc_mount_open *prior = r.first < r.fd ? ns_file(handles[r.first].file) : NULL;
                if (!prior || prior->view->inode != r.inode)
                    return -EINVAL;
                view = prior->view;
            }
            if (view != &base_view)
                atomic_fetch_add_explicit(&view->refs, 1, memory_order_relaxed);
        }
        struct proc_mount_open *o = calloc(1, sizeof *o);
        if (!o || zx_event_create(0, &handles[r.fd].event)) {
            mount_ns_release(view);
            free(o);
            return -ENOMEM;
        }
        o->view = view;
        o->kind = PM_NS;
        o->node = (struct file){pm_names[PM_NS], &pm_marker, 0, 0100444};
        fd_set_file(r.fd, &o->node);
        handles[r.fd].flags = r.flags;
        handles[r.fd].cloexec = r.cloexec;
    }
    return 0;
}
