// SPDX-License-Identifier: GPL-2.0-only
// pos tracks the next absolute byte. done only indexes the caller buffer.
static long sec_fd_read(struct sec_vfs_open *o, unsigned dfd, long nr, uint64_t *x) {
    unsigned flags = handles[dfd].flags;
    if ((flags & 0x200000u) || (flags & 3u) == 1u)
        return -EBADF;
    if (o->kind == SEC_KIND_DIR)
        return -EISDIR;
    size_t count = (size_t)x[2];
    if (!count)
        return 0;
    uint64_t pos = nr == FL_read ? (uint64_t)handles[dfd].pos : x[3];
    if ((int64_t)pos < 0)
        return -EINVAL;
    unsigned char *tmp = malloc(FL_EXT4_BULK_SIZE);
    if (!tmp)
        return -ENOMEM;
    size_t done = 0;
    long final_rc = 0;
    while (done < count) {
        size_t chunk = count - done < FL_EXT4_BULK_SIZE ? count - done : FL_EXT4_BULK_SIZE;
        long r = o->kind == SEC_KIND_BLK ?
            hub_ext4_rpc(FL_EXT4_BREAD, 1, pos, tmp, chunk) :
            hub_ext4_rpc(FL_EXT4_READ, o->ticket, pos, tmp, chunk);
        if (r <= 0) {
            final_rc = r < 0 ? r : 0;
            break;
        }
        size_t got = (size_t)r < chunk ? (size_t)r : chunk;
        if (copyout((long)(x[1] + done), tmp, got) < 0) {
            final_rc = -EFAULT;
            break;
        }
        done += got;
        pos += got;
        if (got < chunk)
            break;
    }
    free(tmp);
    if (nr == FL_read)
        handles[dfd].pos = (size_t)pos;
    return done ? (long)done : final_rc;
}

static long sec_fd_write(struct sec_vfs_open *o, unsigned dfd, long nr, uint64_t *x) {
    unsigned flags = handles[dfd].flags;
    if ((flags & 0x200000u) || !(flags & 3u))
        return -EBADF;
    if (o->kind == SEC_KIND_DIR)
        return -EISDIR;
    size_t count = (size_t)x[2];
    if (!count)
        return 0;
    uint64_t pos = nr == FL_write ? (uint64_t)handles[dfd].pos : x[3];
    if ((int64_t)pos < 0)
        return -EINVAL;
    unsigned char *tmp = malloc(FL_EXT4_BULK_SIZE);
    if (!tmp)
        return -ENOMEM;
    size_t done = 0;
    long final_rc = 0;
    while (done < count) {
        size_t chunk = count - done < FL_EXT4_BULK_SIZE ? count - done : FL_EXT4_BULK_SIZE;
        if (__arch_copy_from_user(tmp, (const void *)(x[1] + done), chunk)) {
            final_rc = -EFAULT;
            break;
        }
        long rc = o->kind == SEC_KIND_BLK ?
            hub_ext4_rpc(FL_EXT4_BWRITE, 1, pos, tmp, chunk) :
            hub_ext4_rpc(FL_EXT4_WRITE, o->ticket, pos, tmp, chunk);
        if (rc < 0) {
            final_rc = rc;
            break;
        }
        done += chunk;
        pos += chunk;
    }
    free(tmp);
    if (nr == FL_write)
        handles[dfd].pos = (size_t)pos;
    return done ? (long)done : final_rc;
}
