// SPDX-License-Identifier: GPL-2.0-only
// Kernfs-style cgroup VFS: open/stat/access, descriptor IO, and cgroup mounts.
// Reuses proc_mount_open lifetime and shared proc seq-file directory cookies.
#ifdef FL_CORE_IMAGES
void guest_pressure_level_notify(unsigned tree, unsigned group, unsigned serial);
#include "pressure.inc"
#endif

// HarmonyOS 7 memmgrservice.cfg configures the service groups *before* its
// explicit memory mount. Have init populate the actual shared tree from its
// first child mkdir, instead of hiding those writes under a later mount.
// Normal mounts then reuse the existing hierarchy, including its members.
static int cg_prepare_memcg(const char *path) {
    if (strncmp(path, MEMCG_ROOT "/", sizeof MEMCG_ROOT) || cg_path_visible(MEMCG_ROOT) ||
        *fs_view->root || !guest_mount_capable())
        return 0;
    unsigned self, uid, gid;
    guest_ids(&self, &uid, &gid);
    if (self != 1 || uid)
        return 0;
    struct cg_req req = {.action = CG_MOUNT, .mode = 0755, .text = "memory"};
    return guest_cgroup(MEMCG_ROOT, &req);
}

static int cg_mount(const char *path, const uint64_t *x) {
    if (!guest_mount_capable())
        return -EPERM;
    char type[512], opts[512];
    int rc = getpath(type, x[2]);
    if (rc)
        return rc;
    if (x[4]) {
        rc = getpath(opts, x[4]);
        if (rc)
            return rc;
    } else
        opts[0] = 0;
    int v2 = !strcmp(type, "cgroup2");
    if (!v2 && strcmp(type, "cgroup"))
        return -EOPNOTSUPP;
    // Accept standard virtual mount flags (nosuid/nodev/noexec/ro/silent/atime/bind/
    // propagation/remount); controller and option conflicts are checked by core.
    struct cg_req req = {.action = CG_MOUNT, .text = opts, .size = strlen(opts),
                         .mode = 0755, .flags = (unsigned)x[3], .fstype_v2 = (unsigned)v2};
    return guest_cgroup(path, &req);
}

static int cg_stat(const struct cg_req *r, uintptr_t dst) {
    uint64_t st[16] = {PM_CGROUP, r->inode, r->mode | (1UL << 32),
                       r->uid | ((uint64_t)r->gid << 32), 0, 0, 0, 4096};
    return copyout(dst, st, sizeof st) < 0 ? -EFAULT : 0;
}

static int cg_path(const char *path, long nr, uint64_t *x) {
    struct cg_req req = {.action = CG_LOOKUP, .mount_target = cg_vfs_mount_target(path)};
    unsigned flags = (unsigned)x[2];
    if (nr == FL_faccessat) {
        if (x[2] & ~7UL)
            return -EINVAL;
        req.access = (unsigned)x[2];
    } else if (nr == FL_openat && !(flags & 0x200000)) {
        if ((flags & 3) == 3)
            return -EINVAL;
        req.access = (flags & 3) == 2 ? 6 : (flags & 1) ? 2 : 4;
        if (flags & 512)
            req.access |= 2;
    }
    int rc = guest_cgroup(path, &req);
    if (rc || nr == FL_faccessat)
        return rc;
    if (nr == FL_newfstatat)
        return cg_stat(&req, x[2]);
    if (nr != FL_openat)
        return -38;
    int dir = req.mode >> 12 == 4;
    if ((flags & 192) == 192)
        return -EEXIST;
    if (dir && (req.access & 2))
        return -EISDIR;
    if (!dir && (flags & 0x10000))
        return -ENOTDIR;
    int fd = fd_find(3, 0);
    if (fd >= MAXFD || fd >= (int)guest_nofile_limit())
        return -EMFILE;
    struct proc_mount_open *o = calloc(1, sizeof *o);
    if (!o || zx_event_create(0, &handles[fd].event)) {
        free(o);
        return -ENOMEM;
    }
    zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_1);
    strcpy(o->name, path);
    o->node = (struct file){o->name, &pm_marker, 0, req.mode};
    o->view = mount_ns_retain();
    o->kind = dir ? PM_DIR : PM_TEXT;
    o->cg_inode = req.inode;
    o->cg_tree = req.tree;
    fd_set_file(fd, &o->node);
    handles[fd].flags = flags & (0x200000 | 0x800 | 3);
    handles[fd].cloexec = flags & 0x80000;
    return fd;
}

#ifdef FL_CORE_IMAGES
static int cg_suffix(const char *path, const char *suffix) {
    size_t a = strlen(path), b = strlen(suffix);
    return a >= b && !strcmp(path + a - b, suffix);
}
#endif

static int cg_fd(struct proc_mount_open *o, unsigned fd, long nr, uint64_t *x) {
    struct cg_req req = {.action = CG_LOOKUP, .inode = o->cg_inode,
                         .mount_target = cg_vfs_mount_target(o->name)};
    if (nr == FL_fstat) {
        int rc = guest_cgroup(o->name, &req);
        return rc ? rc : cg_stat(&req, x[1]);
    }
    if (nr == FL_fchmod || nr == FL_fchown) {
        req.action = nr == FL_fchmod ? CG_MODE : CG_OWNER;
        req.mode = (unsigned)x[1];
        req.uid = (unsigned)x[1];
        req.gid = (unsigned)x[2];
        return guest_cgroup(o->name, &req);
    }
    if (nr == FL_write || nr == FL_pwrite64) {
        if (o->kind != PM_TEXT)
            return -EISDIR;
        if ((handles[fd].flags & 0x200000) || !(handles[fd].flags & 3))
            return -EBADF;
        if (!x[2])
            return 0;
        if (x[2] > 4096)
            return -EINVAL;
        char buf[4097];
        memset(buf, 0, sizeof buf);
        if (__arch_copy_from_user(buf, (const void *)(uintptr_t)x[1], x[2]))
            return -EFAULT;
        if (memchr(buf, 0, x[2]))
            return -EINVAL;
        int rc = 0;
#ifdef FL_CORE_IMAGES
        if (mc_psi_name(o->name)) {
            rc = guest_cgroup(o->name, &req);
            if (!rc)
                rc = mc_psi_attach(fd, o, buf);
        } else if (cg_suffix(o->name, "/cgroup.event_control")) {
            rc = guest_cgroup(o->name, &req);
            if (!rc)
                rc = mc_subscribe(buf);
        } else
#endif
        {
            req.action = CG_WRITE;
            req.text = buf;
            rc = guest_cgroup(o->name, &req);
#ifdef FL_CORE_IMAGES
            if (!rc && cg_suffix(o->name, "/memory.pressure_level")) {
                req.action = CG_LOOKUP;
                req.text = 0;
                if (!guest_cgroup(o->name, &req))
                    guest_pressure_level_notify(req.tree, req.group, req.serial);
            }
#endif
        }
        if (rc)
            return rc;
        free(o->maps);
        o->maps = 0;
        o->maps_size = 0;
        if (nr == FL_write)
            handles[fd].pos += x[2];
        return x[2];
    }
    if ((nr == FL_read || nr == FL_pread64) && o->kind == PM_TEXT) {
        if (handles[fd].flags & 0x200000)
            return -EBADF;
        if ((handles[fd].flags & 3) == 1)
            return -EBADF;
        size_t pos = nr == FL_read ? handles[fd].pos : (size_t)x[3];
        if ((long)pos < 0)
            return -EINVAL;
        if (!x[2])
            return 0;
        if (!pos || !o->maps) {
            size_t cap = 16384;
            size_t max_cap = (size_t)FL_PID_LIMIT * 8 + 65536;
            char *buf = 0;
            int len = -ENOMEM;
            for (;;) {
                free(buf);
                buf = malloc(cap);
                if (!buf)
                    return -ENOMEM;
                req.action = CG_READ;
                req.text = buf;
                req.size = cap;
                len = guest_cgroup(o->name, &req);
                if (len != -EOVERFLOW || cap >= max_cap)
                    break;
                cap *= 2;
            }
            if (len < 0) {
                free(buf);
                return len;
            }
            free(o->maps);
            o->maps = buf;
            o->maps_size = (size_t)len;
        }
        size_t avail = pos < o->maps_size ? o->maps_size - pos : 0;
        size_t n = (size_t)x[2] < avail ? (size_t)x[2] : avail;
        if (n && copyout(x[1], o->maps + pos, n) < 0)
            return -EFAULT;
        if (nr == FL_read)
            handles[fd].pos += n;
        return (long)n;
    }
    // -38 (ENOSYS) lets proc_mount_fd handle getdents/lseek and files.c handle seek.
    return -38;
}
