// SPDX-License-Identifier: GPL-2.0-only
#include "functionfs-wire.h"
enum { FFS_TOP = FFS_UDC + 1 };
#define FFS_PATH "/dev/usb-ffs/"
#define FFS_GADGET "/config/usb_gadget/g1"
#define FFS_CONFIG FFS_GADGET "/configs/b.1/f"
#define FFS_FILE(name) {FFS_PATH name,NULL,0,0040500}, {FFS_PATH name "/ep0",NULL,0,0100600}, \
                       {FFS_PATH name "/ep1",NULL,0,0100600}, {FFS_PATH name "/ep2",NULL,0,0100600}
static const struct file ffs_nodes[] = {
    FFS_FILE("adb"), FFS_FILE("hdc"), {FFS_GADGET "/UDC", NULL, 0, 0100644},
    {"/dev/usb-ffs", NULL, 0, 0040770}
};
#undef FFS_FILE
static const char *const ffs_targets[] = {
    FFS_GADGET "/functions/ffs.adb", FFS_GADGET "/functions/ffs.hdc"
};
static int fl_ffs_node(const struct file *file) {
    uintptr_t off = (uintptr_t)file - (uintptr_t)ffs_nodes;
    return off < sizeof ffs_nodes && !(off % sizeof *file);
}
static int ffs_index(const char *p) {
    if (p && !strcmp(p, "/dev/usb-ffs"))
        return FFS_TOP;
    if (!p || (strncmp(p, FFS_PATH, sizeof FFS_PATH - 1) && strcmp(p, FFS_GADGET "/UDC")))
        return -1;
    for (unsigned i = 0; i <= FFS_UDC; ++i)
        if (!strcmp(p, ffs_nodes[i].path))
            return (int)i;
    return -1;
}
static int ffs_slot(const char *p) {
    if (strncmp(p, FFS_CONFIG, sizeof FFS_CONFIG - 1))
        return -1;
    p += sizeof FFS_CONFIG - 1;
    return p[0] >= '1' && p[0] <= '8' && !p[1] ? p[0] - '1' : -1;
}
static long fl_ffs_link(const char *path, const char *target) {
    int slot = ffs_slot(path);
    if (slot < 0)
        return -38;
    struct fl_usb_op q = {.node = (unsigned)slot, .action = target ? FFS_LINK : FFS_UNLINK};
    if (target) {
        if (!strcmp(target, ffs_targets[1]))
            q.offset = 1;
        else if (strcmp(target, ffs_targets[0]))
            return -38;
    }
    return hub_ffs(&q, NULL);
}
static int ffs_arg(char *opt, struct ffs_options *o) {
    char *s = strchr(opt, '=');
    if (!s || !s[1])
        return -EINVAL;
    *s++ = 0;
    unsigned base = s[0] == '0' ? 8 : 10;
    if (base == 8 && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
        if (!*s)
            return -EINVAL;
    }
    unsigned v = 0;
    while (*s) {
        unsigned d = *s >= '0' && *s <= '9' ? *s - '0' :
                     *s >= 'a' && *s <= 'f' ? *s - 'a' + 10 :
                     *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : 16;
        if (d >= base || v > (UINT32_MAX - d) / base)
            return -EINVAL;
        v = v * base + d;
        ++s;
    }
    if (!strcmp(opt, "uid") && v != UINT32_MAX)
        o->uid = v;
    else if (!strcmp(opt, "gid") && v != UINT32_MAX)
        o->gid = v;
    else if (!strcmp(opt, "no_disconnect") && v <= 1)
        o->no_disconnect = v;
    else if (!strcmp(opt, "mode") || !strcmp(opt, "rmode") || !strcmp(opt, "fmode")) {
        if (*opt != 'f')
            o->rmode = v & 0555;
        if (*opt != 'r')
            o->fmode = v & 0666;
    } else
        return -EINVAL;
    return 0;
}
static long fl_ffs_mount(const char *path, long nr, const char *type, uint64_t *x) {
    int id = ffs_index(path);
    if (nr == FL_mount && (!type || strcmp(type, "functionfs")))
        return -38;
    if (id != 0 && id != FFS_STRIDE)
        return nr == FL_mount ? -ENODEV : -38;
    if (!guest_mount_capable() || *fs_view->root)
        return -EPERM;
    struct fl_usb_op q = {.node = (unsigned)id, .action = FFS_UNMOUNT};
    if (nr == FL_umount2) {
        if (x[1] & ~8UL)
            return -EOPNOTSUPP;
        int rc = hub_ffs(&q, NULL);
        if (!rc && tasks)
            atomic_fetch_and(&tasks->ffs_mounts, ~(1u << (id / FFS_STRIDE)));
        return rc;
    }
    if (x[3] & (32UL | 4096UL | 8192UL | 0x1e0000UL))
        return -EOPNOTSUPP;
    char name[512], opts[512] = {0};
    int rc = getpath(name, x[0]);
    if (!rc && x[4])
        rc = getpath(opts, x[4]);
    if (rc)
        return rc;
    if (strcmp(name, id ? "hdc" : "adb"))
        return -ENODEV;
    struct ffs_options o = {.rmode = 0500, .fmode = 0600};
    for (char *item = opts; item && *item;) {
        char *comma = strchr(item, ',');
        if (comma)
            *comma++ = 0;
        if ((rc = ffs_arg(item, &o)))
            return rc;
        item = comma;
    }
    unsigned bit = 1u << (id / FFS_STRIDE);
    // Linux functionfs reuses one superblock per function instance. Mounting
    // the same instance again stacks a vfsmount and keeps endpoints intact.
    if (tasks && (atomic_load(&tasks->ffs_mounts) & bit))
        return 0;
    q.action = FFS_MOUNT;
    memcpy(q.bytes, &o, sizeof o);
    q.len = sizeof o;
    rc = hub_ffs(&q, NULL);
    if (rc == -EBUSY) {
        rc = 0;
    }
    if (!rc && tasks)
        atomic_fetch_or(&tasks->ffs_mounts, bit);
    char msg[100];
    snprintf(msg, sizeof msg, "FL_FUNCTIONFS mount=%s uid=%u gid=%u rc=%d\n", name, o.uid, o.gid, rc);
    zx_debug_write(msg, strlen(msg));
    return rc;
}
static int ffs_info_read(unsigned id, struct ffs_info *info) {
    if (id == FFS_TOP) {
        struct ffs_info mount;
        memset(info, 0, sizeof *info);
        for (unsigned i = 0; i < 2; ++i) {
            int rc = ffs_info_read(i * FFS_STRIDE, &mount);
            if (!rc)
                info->ready |= 1u << i;
            else if (rc != -ENOENT)
                return rc;
        }
        info->opts = (struct ffs_options){.uid = 2000, .gid = 2000, .rmode = 0770};
        return info->ready ? 0 : -ENOENT;
    }
    struct fl_usb_op q = {.node = id, .action = FFS_INFO};
    int rc = hub_ffs(&q, NULL);
    if (rc)
        return rc;
    if (q.len != sizeof *info)
        return -EIO;
    memcpy(info, q.bytes, sizeof *info);
    return 0;
}
static long fl_ffs_statfs(const char *path, uint64_t out) {
    int id = ffs_index(path);
    if (id < 0 || id >= FFS_UDC)
        return -38;
    struct ffs_info info;
    int rc = ffs_info_read(id, &info);
    if (rc)
        return rc;
    struct guest_statfs st = fs_info(0xa647361, 0, 0, info.ready ? 4 : 2, 0, 0);
    return copyout(out, &st, sizeof st) < 0 ? -EFAULT : 0;
}
static long ffs_stat(unsigned id, struct ffs_info *info, uintptr_t user) {
    int dir = id == FFS_TOP || (!(id % FFS_STRIDE) && id != FFS_UDC);
    unsigned mode = id == FFS_UDC ? 0100644 : dir ? 0040000 | info->opts.rmode : 0100000 | info->opts.fmode;
    uint64_t st[16] = {0xa647361, 1 + id, mode | ((dir ? 2UL : 1UL) << 32),
                       info->opts.uid | ((uint64_t)info->opts.gid << 32), 0, 0, 0, 4096};
    return copyout(user, st, sizeof st) < 0 ? -EFAULT : 0;
}
static long fl_ffs_path(const char *path, long nr, uint64_t *x) {
    int id = ffs_index(path);
    if (id < 0) {
        int slot = ffs_slot(path);
        if (slot < 0 || nr != FL_readlinkat)
            return -38;
        struct fl_usb_op link = {.action = FFS_READLINK, .node = (unsigned)slot};
        int rc = hub_ffs(&link, NULL);
        if (rc || link.offset > 1)
            return rc ? rc : -EIO;
        const char *target = ffs_targets[link.offset];
        size_t len = strlen(target);
        return x[3] ? copyout(x[2], target, x[3] < len ? x[3] : len) : -EINVAL;
    }
    struct ffs_info i = {0};
    int rc = id == FFS_UDC ? 0 : ffs_info_read(id, &i);
    if (rc)
        return rc == -ENOENT && (id == FFS_TOP || !(id % FFS_STRIDE)) ? -38 : rc;
    if (nr == FL_readlinkat)
        return -EINVAL;
    if (nr == FL_newfstatat)
        return ffs_stat(id, &i, x[2]);
    if (nr != FL_openat && nr != FL_faccessat)
        return -38;
    int dir = id == FFS_TOP || (id != FFS_UDC && !(id % FFS_STRIDE));
    unsigned flags = x[2], path_only = nr == FL_openat && (flags & 0x200000);
    struct file view = ffs_nodes[id];
    if (id != FFS_UDC)
        view.mode = dir ? 0040000 | i.opts.rmode : 0100000 | i.opts.fmode;
    unsigned want = nr == FL_faccessat ? flags : path_only ? 0 :
                    (flags & 3) == 2 ? 6 : (flags & 3) ? 2 : 4;
    rc = access_mode_as(&view, want, nr == FL_openat ? 0x200 : 0, i.opts.uid, i.opts.gid);
    if (rc || nr == FL_faccessat)
        return rc;
    if ((flags & 0x10000) && !dir)
        return -ENOTDIR;
    if ((flags & 192) == 192)
        return -EEXIST;
    if (dir && (flags & 3))
        return -EISDIR;
    int fd = fd_find(3, 0);
    if (fd >= (int)guest_nofile_limit())
        return -EMFILE;
    if (!dir && id != FFS_UDC && !path_only) {
        struct fl_usb_op q = {.action = FFS_OPEN, .node = (unsigned)id};
        rc = hub_ffs(&q, &handles[fd].event);
        if (rc)
            return rc;
    }
    handles[fd].flags = flags & 0x37fc03u;
    handles[fd].cloexec = !!(flags & 0x80000);
    fd_set_file(fd, &ffs_nodes[id]);
    return fd;
}
// A process may cache one waitable stream per fixed transport. All transfers
// still require an active lease and current ENABLE. Only supervisors have
// access to this socket, never guest handles or device-credential material.
static zx_handle_t ffs_streams[2];
static int ffs_transport(unsigned id, zx_handle_t *transport, struct ffs_info *info) {
    unsigned which = id / FFS_STRIDE;
    if (which > 1 || id % FFS_STRIDE < FFS_ONE)
        return -EINVAL;
    zx_handle_t *slot = &ffs_streams[which];
    struct fl_usb_op q = {.node = id, .action = *slot ? FFS_QUERY : FFS_STREAM};
    int rc = hub_ffs(&q, *slot ? NULL : slot);
    if (rc)
        return rc;
    if (q.len != sizeof *info)
        return -EIO;
    memcpy(info, q.bytes, sizeof *info);
    *transport = *slot;
    return info->enabled ? 0 : -EAGAIN;
}
static int fl_ffs_poll(int fd, struct fl_pollfd *p, struct fl_poll_source *s) {
    const struct file *f = by_fd(fd);
    if (!fl_ffs_node(f))
        return -38;
    unsigned id = (unsigned)(f - ffs_nodes), ep = id % FFS_STRIDE;
    if (!ep || id == FFS_TOP)
        return -38;
    s->handle = handles[fd].event;
    s->hangup = ZX_EVENTPAIR_PEER_CLOSED;
    if (ep == FFS_ZERO) {
        s->read = ZX_USER_SIGNAL_0;
        s->write = ZX_USER_SIGNAL_1;
        return 0;
    }
    struct ffs_info info;
    zx_handle_t stream;
    int rc = ffs_transport(id, &stream, &info);
    if (rc == -EAGAIN)
        s->read = s->write = ZX_USER_SIGNAL_0;
    else if (rc)
        p->revents = FL_POLL_ERR;
    else {
        s->handle = stream;
        s->hangup = ZX_SOCKET_PEER_CLOSED | ZX_USER_SIGNAL_1;
        if (info.desc[ep-FFS_ONE][2] & 128)
            s->write = ZX_SOCKET_WRITABLE;
        else
            s->read = ZX_SOCKET_READABLE;
    }
    return 0;
}
static int ffs_wait(int fd, zx_handle_t stream, int write) {
    if (file_status(fd) & 0x800)
        return -EAGAIN;
    zx_handle_t lease = handles[fd].event;
    zx_handle_t signal;
    int start = fl_poll_begin(0, 0, 0, &signal);
    if (start)
        return start;
    zx_wait_item_t items[] = {
        {signal, ZX_USER_SIGNAL_0, 0},
        {lease, ZX_EVENTPAIR_PEER_CLOSED | (stream ? ZX_USER_SIGNAL_2 : ZX_USER_SIGNAL_0), 0},
        {stream, ZX_SOCKET_PEER_CLOSED | ZX_USER_SIGNAL_1 |
                     (write ? ZX_SOCKET_WRITABLE : ZX_SOCKET_READABLE), 0}
    };
    guest_wait_unlock();
    int rc = zx_object_wait_many(items, stream ? 3 : 2, ZX_TIME_INFINITE);
    guest_wait_lock();
    int result = 0;
    if (handles[fd].event != lease || rc == ZX_ERR_CANCELED)
        result = -EBADF;
    else if (rc)
        result = -EIO;
    else if (fl_poll_interrupted())
        result = -EINTR;
    else if ((items[1].pending & (ZX_EVENTPAIR_PEER_CLOSED | ZX_USER_SIGNAL_2)) ||
             (items[2].pending & (ZX_SOCKET_PEER_CLOSED | ZX_USER_SIGNAL_1)))
        result = -ESHUTDOWN;
    return (int)fl_poll_end(result);
}
static long ffs_control(int fd, unsigned id, int writing, uint64_t *x) {
    struct fl_usb_op q = {.node = id, .action = writing ? FFS_CONTROL : FFS_EVENTS};
    if (writing) {
        if (x[2] > sizeof q.bytes)
            return -E2BIG;
        if (__arch_copy_from_user(q.bytes, (void *)x[1], x[2]))
            return -EFAULT;
        q.len = x[2];
    } else if (x[2] < sizeof(struct ffs_event))
        return -EINVAL;
    for (;;) {
        int rc = hub_ffs(&q, NULL);
        if (!rc) {
            if (writing)
                return (long)x[2];
            if (q.len != sizeof(struct ffs_event))
                return -EIO;
            return copyout(x[1], q.bytes, q.len);
        }
        if (rc != -EAGAIN || writing)
            return rc;
        if ((rc = ffs_wait(fd, 0, 0)))
            return rc;
    }
}
static long ffs_bulk(int fd, unsigned id, int writing, uint64_t *x) {
    if (!x[2])
        return 0;
    size_t len = x[2] > 65536 ? 65536 : x[2];
    for (;;) {
        struct ffs_info info;
        zx_handle_t stream = 0;
        int rc = ffs_transport(id, &stream, &info);
        if (rc && rc != -EAGAIN)
            return rc;
        if (!rc) {
            unsigned ep = id % FFS_STRIDE - FFS_ONE;
            if (!!(info.desc[ep][2] & 128) != writing)
                return -EPIPE;
            unsigned char *buf = malloc(len);
            if (!buf)
                return -ENOMEM;
            if (writing && __arch_copy_from_user(buf, (void *)x[1], len)) {
                free(buf);
                return -EFAULT;
            }
            size_t actual = 0;
            rc = writing ? zx_socket_write(stream, 0, buf, len, &actual) :
                           zx_socket_read(stream, 0, buf, len, &actual);
            if (!rc && !writing && copyout(x[1], buf, actual) < 0) {
                free(buf);
                return -EFAULT;
            }
            free(buf);
            if (!rc)
                return (long)actual;
            if (rc != ZX_ERR_SHOULD_WAIT)
                return rc == ZX_ERR_PEER_CLOSED ? -ESHUTDOWN : -EIO;
        } else
            stream = 0;
        if ((rc = ffs_wait(fd, stream, writing)))
            return rc;
    }
}
static long ffs_ioctl(unsigned id, unsigned cmd, uintptr_t arg) {
    unsigned ep = id % FFS_STRIDE;
    struct ffs_info info;
    int rc = ffs_info_read(id, &info);
    if (rc)
        return rc;
    if (ep == FFS_ZERO) {
        if (cmd != 0x6780)
            return -ENOTTY;
        if (!info.bound)
            return -ENODEV;
        return arg == info.interface_id ? 0 : -EDOM;
    }
    if (!info.enabled)
        return -ESHUTDOWN;
    const uint8_t *desc = info.desc[ep-FFS_ONE];
    if (cmd == 0x6781)
        return desc[2];
    if (cmd == 0x80096782u || cmd == 0x80076782u)
        return copyout(arg, desc, 7) < 0 ? -EFAULT : 0;
    zx_handle_t channel;
    if ((rc = ffs_transport(id, &channel, &info)))
        return rc;
    if (cmd == 0x6701) {
        zx_info_socket_t state;
        if (zx_object_get_info(channel, ZX_INFO_SOCKET, &state, sizeof state, NULL, NULL))
            return -EIO;
        return (long)((desc[2] & 128) ? state.tx_buf_size : state.rx_buf_available);
    }
    if (cmd == 0x6702 && !(desc[2] & 128)) {
        uint8_t discard[1024];
        zx_info_socket_t state;
        if (zx_object_get_info(channel, ZX_INFO_SOCKET, &state, sizeof state, NULL, NULL))
            return -EIO;
        for (size_t left = state.rx_buf_available; left;) {
            size_t n;
            rc = zx_socket_read(channel, 0, discard, left > sizeof discard ? sizeof discard : left, &n);
            if (rc == ZX_ERR_SHOULD_WAIT)
                break;
            if (rc || !n)
                return -EIO;
            left -= n;
        }
        return 0;
    }
    return cmd == 0x6702 || cmd == 0x6703 ? -EOPNOTSUPP : -ENOTTY;
}
static long ffs_list(int fd, unsigned id, struct ffs_info *info, uint64_t *x) {
    unsigned lead = description(fd);
    const char *names[] = {".", "..", "ep0", "ep1", "ep2"};
    unsigned count = info->ready ? 5 : 3;
    if (id == FFS_TOP) {
        count = 2;
        if (info->ready & 1)
            names[count++] = "adb";
        if (info->ready & 2)
            names[count++] = "hdc";
    }
    size_t total = 0;
    for (size_t pos = handles[lead].pos; pos < count; ++pos) {
        uint8_t rec[24] = {0};
        uint64_t ino = id + (pos < 2 ? 1 : pos), next = pos + 1;
        if (id == FFS_TOP && pos >= 2)
            ino = names[pos][0] == 'a' ? 1 : 1 + FFS_STRIDE;
        if (x[2] - total < sizeof rec)
            return total ? (long)total : -EINVAL;
        memcpy(rec, &ino, 8);
        memcpy(rec + 8, &next, 8);
        rec[16] = sizeof rec;
        rec[18] = pos < 2 || id == FFS_TOP ? 4 : 8;
        memcpy(rec + 19, names[pos], strlen(names[pos]));
        if (copyout(x[1] + total, rec, sizeof rec) < 0)
            return total ? (long)total : -EFAULT;
        total += sizeof rec;
        handles[lead].pos = next;
    }
    return (long)total;
}
static long ffs_udc_io(int fd, int writing, uint64_t *x) {
    unsigned lead = description(fd);
    struct fl_usb_op q = {.node = FFS_UDC, .action = writing ? FFS_UDC_SET : FFS_UDC_GET};
    if (!x[2])
        return 0;
    if (writing) {
        if (x[2] > sizeof q.bytes)
            return -E2BIG;
        q.len = x[2];
        if (__arch_copy_from_user(q.bytes, (void *)x[1], q.len))
            return -EFAULT;
    }
    int rc = hub_ffs(&q, NULL);
    if (rc)
        return rc;
    size_t pos = handles[lead].pos;
    if (!writing) {
        if (pos >= q.len)
            return 0;
        size_t n = q.len - pos;
        if (n > x[2])
            n = x[2];
        if (copyout(x[1], q.bytes + pos, n) < 0)
            return -EFAULT;
        q.len = n;
    }
    handles[lead].pos += q.len;
    return q.len;
}
static long fl_ffs_fd(const struct file *file, int fd, long nr, uint64_t *x) {
    if (!fl_ffs_node(file))
        return -38;
    unsigned id = (unsigned)(file - ffs_nodes), ep = id % FFS_STRIDE;
    if (id == FFS_TOP)
        ep = 0;
    if (nr == FL_fstat || nr == FL_getdents64) {
        struct ffs_info info = {0};
        int rc = id == FFS_UDC ? 0 : ffs_info_read(id, &info);
        if (rc)
            return rc;
        if (nr == FL_fstat)
            return ffs_stat(id, &info, x[1]);
        return ep || id == FFS_UDC ? -ENOTDIR : ffs_list(fd, id, &info, x);
    }
    if (ep && (nr == FL_lseek || nr == FL_pread64 || nr == FL_pwrite64))
        return -ESPIPE;
    if (ep && nr == FL_ioctl)
        return ffs_ioctl(id, x[1], x[2]);
    if (nr != FL_read && nr != FL_write)
        return -38;
    int writing = nr == FL_write;
    unsigned flags = file_status(fd);
    if ((flags & 0x200000) || (writing ? !(flags & 3) : (flags & 3) == 1))
        return -EBADF;
    if (id == FFS_UDC)
        return ffs_udc_io(fd, writing, x);
    if (!ep)
        return -EISDIR;
    return ep == FFS_ZERO ? ffs_control(fd, id, writing, x) : ffs_bulk(fd, id, writing, x);
}
