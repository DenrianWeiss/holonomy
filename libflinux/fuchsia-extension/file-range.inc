// Huawei 6.6 fs/open.c validation. Only volatile guest VMOs are mutable.
// File length and VMO allocation are distinct for KEEP_SIZE reservations.
static int change_size(const struct file *f, uint64_t size) {
    if (size > INT64_MAX)
        return -22;
    if (f->mode >> 12 != 8)
        return f->mode >> 12 == 4 ? -21 : -22;
    struct file *p = mutable_node(f);
    if (!p)
        return -30;
    if (!allow_resize(p, size))
        return -28;
#ifdef FL_CORE_IMAGES
    if (install_write_open(p))
        return -1;
#endif
    zx_handle_t v = backing(p);
    // Do not clamp to the longest local mapping. This would expose stale
    // bytes to other runners and make a truncate invisible to fstat.
    ws_shared_refresh(p);
    uint64_t old = p->size;
    if (zx_vmo_set_size(v, size))
        return -22;
    if (size < old && (size & 4095))
        zx_vmo_op_range(v, ZX_VMO_OP_ZERO, size, 4096 - (size & 4095), NULL, 0);
    if (p->path && strstr(p->path, "-shm")) {
        zx_info_handle_basic_t info = {0};
        zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL);
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        char line[160];
        snprintf(line, sizeof line, "FL_WS_RESIZE pid=%u koid=%lu old=%lu eof=%lu\n",
                 pid, (unsigned long)info.koid, (unsigned long)old, (unsigned long)size);
        zx_debug_write(line, strlen(line));
    }
    workspace_size(p, size);
    notify_change(p, I_MODIFY, 0);
    return 0;
}

static long file_allocate(const struct file *file, uint64_t *x) {
    if (!file)
        return -9;
    const unsigned mode = x[1];
    const uint64_t off = x[2], len = x[3];
    if (off > INT64_MAX || !len || len > INT64_MAX)
        return -22;
    if (mode & ~0x13u || ((mode & 2) && mode != 3))
        return -95;
    if (!(handles[description(x[0])].flags & 3))
        return -9;
    if (off > INT64_MAX - len)
        return -27;
    if (file->mode >> 12 != 8)
        return file->mode >> 12 == 4 ? -21 : -19;
    struct file *p = mutable_node(file);
    if (!p)
        return -30;
    const uint64_t end = off + len;
    ws_shared_refresh(p);
    uint64_t old = p->size;
    // A hidden reservation past EOF requires charging and snapshotting
    // physical pages separately. Reject that case until both are available.
    if ((mode & 1) && !(mode & 2) && end > old)
        return -95;
    if (!(mode & 1) && !allow_resize(p, end))
        return -28;
#ifdef FL_CORE_IMAGES
    if (install_write_open(p))
        return -1;
#endif
    zx_handle_t v = backing(p);
    uint64_t limit = (mode & 2) && end > old ? old : end;
    int grown = limit > old;
    if (grown && zx_vmo_set_size(v, limit))
        return -28;
    int rc = 0;
    if (limit > off) {
        if (mode & (2 | 16))
            rc = zx_vmo_op_range(v, ZX_VMO_OP_ZERO, off, limit - off, NULL, 0);
        else
            rc = zx_vmo_op_range(v, ZX_VMO_OP_COMMIT, off & ~4095UL,
                                 ((limit + 4095) & ~4095UL) - (off & ~4095UL), NULL, 0);
    }
    if (rc) {
        if (grown)
            zx_vmo_set_size(v, old);
        return rc == ZX_ERR_NO_MEMORY ? -28 : -5;
    }
    if (limit > old)
        workspace_size(p, limit);
    notify_change(p, I_MODIFY, 0);
    return 0;
}

static long guest_vector2(long nr, uint64_t *x, const struct file *file) {
    if (!file)
        return -9;
    int write = nr == FL_pwritev2;
    unsigned flags = x[5];
    if ((flags & ~0x1fu) || (!write && (flags & 16)))
        return -95;
    if (flags & 8) // RWF_NOWAIT requires a resident-page check
        return -95;
    uint64_t args[6];
    memcpy(args, x, sizeof args);
    int current = x[3] == UINT64_MAX;
    if (!current && (int64_t)x[3] < 0) return -EINVAL;
    if (write && (flags & 16)) {
        ws_shared_refresh((struct file *)file);
        args[3] = file->size;
        long rc = file_call(FL_pwritev, args);
        if (current && rc > 0)
            desc_pos_store(x[0], args[3] + rc);
        return rc;
    }
    return file_call(write ? (current ? FL_writev : FL_pwritev) :
                             (current ? FL_readv : FL_preadv), args);
}
