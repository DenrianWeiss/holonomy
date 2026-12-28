// SPDX-License-Identifier: GPL-2.0-only
// NVE is an ioctl-only device. The host never supplies factory data.
static int nve_node(const struct file *file) {
    return file && file->path && !strcmp(file->path, "/dev/nve0");
}
static long nve_ioctl(int fd, unsigned cmd, uintptr_t arg) {
    if (cmd != FL_NVE_IOCTL)
        return -25;
    if (!arg)
        return -12;
    struct fl_nve_request item;
    if (__arch_copy_from_user(&item, (void *)arg, sizeof item))
        return -14;
    unsigned mode = handles[description(fd)].flags & 3;
    if ((item.nv_operation == FL_NVE_WRITE && !mode) ||
        (item.nv_operation == FL_NVE_READ && mode == 1))
        return -9;
    int rc = hub_nve(NVE_TRANSFER, &item);
    if (!rc && item.nv_operation == FL_NVE_READ &&
        __arch_copy_to_user((void *)arg, &item, sizeof item))
        return -14;
    return rc;
}
static int nve_assign(unsigned uid, unsigned gid) {
    if (uid != 5004 || gid != 1000)
        return -1;
    int rc = hub_nve(NVE_ASSIGN, NULL);
    if (!rc) {
        static const char marker[] = "FL_NVE owner=5004 group=1000\n";
        zx_debug_write(marker, sizeof marker - 1);
    }
    return rc;
}

// The two commercial lookup paths refer to one partition. The process
// registry owns its fixed-length VMO, open descriptions own reduced views.
int guest_oem_node(const struct file *file) {
    return file && file->path && (file->mode >> 12) == 6 &&
           (!strcmp(file->path, FL_OEMINFO_PATH) || !strcmp(file->path, FL_OEMINFO_BOOT_PATH));
}
static int oem_authorized(void) {
    unsigned p, uid, gid;
    guest_ids(&p, &uid, &gid);
    return fl_oem_allowed(uid, guest_domain());
}
static void oem_trace(const char *op, long rc) {
    static unsigned n;
    if (++n <= 10 || !(n & (n - 1))) {
        char text[100];
        snprintf(text, sizeof text, "FL_OEMINFO op=%s rc=%ld samples=%u\n", op, rc, n);
        zx_debug_write(text, strlen(text));
    }
}
static long oem_open(const struct file *file, unsigned flags) {
    if (flags & 0x10000)
        return -ENOTDIR;
    if ((flags & 192) == 192)
        return -EEXIST;
    if ((flags & 3) == 3)
        return -EINVAL;
    int fd = fd_find(3, 0);
    if (fd >= (int)guest_nofile_limit())
        return -EMFILE;
    if (!(flags & 0x200000u)) { // O_PATH has no block access
        zx_handle_t volume;
        int rc = hub_oeminfo(flags & 3, &volume);
        oem_trace("open", rc);
        if (rc)
            return rc;
        handles[fd].oem_volume = volume;
    }
    handles[fd].cloexec = flags & 0x80000;
    handles[fd].flags = flags & 0x37fc03u;
    fd_set_file(fd, file);
    return fd;
}
int guest_oem_map(long fd, unsigned prot, unsigned type, uint64_t offset,
                  uint64_t size, uint32_t *view) {
    if (!guest_oem_node(by_fd(fd)))
        return -EBADF;
    unsigned lead = description(fd), mode = handles[lead].flags & 3;
    if (!oem_authorized() || mode == 1 || (prot & 4) || ((prot & 2) && !mode))
        return -EACCES;
    if (type != 1 && type != 3)
        return -EOPNOTSUPP;
    if (!size || offset >= FL_OEMINFO_BYTES || size > FL_OEMINFO_BYTES - offset)
        return -EINVAL;
    int rc = zx_handle_duplicate(handles[lead].oem_volume, ZX_RIGHT_SAME_RIGHTS, view) ? -ENOMEM : 0;
    oem_trace("shared_view", rc);
    return rc;
}
static long oem_io(int fd, long nr, const uint64_t *x) {
    unsigned lead = description(fd), mode = handles[lead].flags & 3;
    struct guest_handle *h = &handles[lead];
    if (!h->oem_volume)
        return -EBADF;
    if (!oem_authorized())
        return -EACCES;
    if (nr == FL_ioctl) {
        uint64_t value;
        int n = fl_oem_geometry((unsigned)x[1], &value);
        if (n < 0)
            return n;
        int rc = __arch_copy_to_user((void *)x[2], &value, n) ? -EFAULT : 0;
        oem_trace(x[1] == 0x1260 ? "BLKGETSIZE" : "geometry", rc);
        return rc;
    }
    if (nr == FL_lseek) {
        uint64_t offset;
        int rc = fl_oem_seek(h->pos, (int64_t)x[1], x[2], &offset);
        if (rc)
            return rc;
        return h->pos = offset;
    }
    if (nr == FL_fsync || nr == FL_fdatasync)
        return 0; // Direct VMO writes have no private cache.
    int writing = nr == FL_write || nr == FL_pwrite64;
    if ((writing && !mode) || (!writing && mode == 1))
        return -EBADF;
    int positional = nr == FL_pread64 || nr == FL_pwrite64;
    uint64_t pos = positional ? x[3] : h->pos;
    long count = fl_oem_count(pos, x[2], writing);
    if (count <= 0)
        return count;
    char buf[4096];
    long done = 0;
    while (done < count) {
        size_t n = (size_t)(count - done);
        if (n > sizeof buf)
            n = sizeof buf;
        uintptr_t addr = x[1] + done;
        if (addr < x[1] || n > UINTPTR_MAX - addr)
            return done ? done : -EFAULT;
        if (writing) {
            if (__arch_copy_from_user(buf, (void *)addr, n))
                return done ? done : -EFAULT;
            if (zx_vmo_write(h->oem_volume, buf, pos + done, n))
                return done ? done : -EIO;
        } else {
            if (zx_vmo_read(h->oem_volume, buf, pos + done, n))
                return done ? done : -EIO;
            if (__arch_copy_to_user((void *)addr, buf, n))
                return done ? done : -EFAULT;
        }
        done += n;
        if (!positional)
            h->pos = pos + done;
    }
    return done;
}
