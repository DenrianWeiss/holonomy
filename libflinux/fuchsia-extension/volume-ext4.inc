// SPDX-License-Identifier: GPL-2.0-only
// Guest VFS view of the supervisor native ext4 volume mounted for secure_storage
// and the raw ram2 block device. Persistent state lives in native ext4/brd;
// per-open descriptors cache path, relative path, mode and native ticket.
// Non-ext4 paths return -38 so ordinary VFS handling continues.

#include "volume-ext4.h"

static const unsigned char sec_vfs_marker;
enum { SEC_KIND_FILE = 1, SEC_KIND_DIR = 2, SEC_KIND_BLK = 3 };
struct sec_vfs_open {
    struct file node;
    uint64_t ticket;
    char path[512], rel[FL_EXT4_PATH_MAX];
    unsigned kind;
};

static int sec_vfs_node(const struct file *f) {
    return f && f->data == &sec_vfs_marker;
}

static const char sec_ram2_path[] = "/dev/ram2";
static const char sec_byname_path[] = "/dev/block/by-name/secure_storage";
static const char sec_metadata_target[] = "/metadata";
static const char sec_metadata_byname_path[] = "/dev/block/by-name/metadata";
static const char sec_metadata_subdir[] = "metadata";

static long sec_stat_rel(const char *rel, int follow, struct fl_ext4_stat *out) {
    union {
        struct fl_ext4_path_arg arg;
        struct fl_ext4_stat st;
    } u;
    memset(&u, 0, sizeof u);
    strcpy(u.arg.path, rel);
    long rc = hub_ext4_rpc(FL_EXT4_STAT, 1, follow ? 0 : FL_EXT4_AT_SYMLINK_NOFOLLOW,
                          &u, sizeof u.arg);
    if (!rc)
        *out = u.st;
    return rc;
}

// /metadata lives in its own subdirectory of the shared native ext4 volume so
// its root inode and children never alias /sec_storage (which maps to "." of
// the same volume). Source and target of the guest mount stay equal so
// resolve_mount() leaves guest paths in guest coordinates.
static long sec_rel_for_mount(const struct guest_bind *m, const char *guest_path,
                              char out[FL_EXT4_PATH_MAX]) {
    char sub[FL_EXT4_PATH_MAX];
    long rc = fl_ext4_rel_from_guest(m->target, guest_path, sub);
    if (rc)
        return rc;
    if (strcmp(m->target, sec_metadata_target)) {
        strcpy(out, sub);
        return 0;
    }
    if (!strcmp(sub, ".")) {
        strcpy(out, sec_metadata_subdir);
        return 0;
    }
    int n = snprintf(out, FL_EXT4_PATH_MAX, "%s/%s", sec_metadata_subdir, sub);
    return n < 0 || (size_t)n >= FL_EXT4_PATH_MAX ? -ENAMETOOLONG : 0;
}

int sec_metadata_boot_mount(void) {
    if (!guest_mount_capable() || fs_view->root[0])
        return -EPERM;
    struct guest_bind *m = covering_mount(sec_metadata_target, 0);
    if (m && m->mount_kind == GM_EXT4 && !strcmp(m->target, sec_metadata_target))
        return 0;
    struct fl_ext4_info info;
    long rc = hub_ext4_rpc(FL_EXT4_INFO, 1, 0, &info, sizeof info);
    if (rc)
        return rc;
    if (!info.capacity_bytes || info.fs_blocks != FL_EXT4_BLOCKS)
        return -EIO;
    struct fl_ext4_path_arg pa;
    memset(&pa, 0, sizeof pa);
    strcpy(pa.path, sec_metadata_subdir);
    rc = hub_ext4_rpc(FL_EXT4_MKDIR, 1, 0755, &pa, sizeof pa);
    if (rc && rc != -EEXIST)
        return rc;
    struct fl_ext4_chown_arg ca;
    memset(&ca, 0, sizeof ca);
    strcpy(ca.path, sec_metadata_subdir);
    rc = hub_ext4_rpc(FL_EXT4_CHOWN, 1, 0, &ca, sizeof ca);
    if (rc)
        return rc;
    rc = hub_ext4_rpc(FL_EXT4_CHMOD, 1, 0755, &pa, sizeof pa);
    if (rc)
        return rc;
    struct fl_ext4_stat st;
    rc = sec_stat_rel(sec_metadata_subdir, 1, &st);
    if (rc)
        return rc;
    if ((st.mode & 0170000) != 0040000)
        return -ENOTDIR;
    struct fl_ext4_xset_arg xs;
    static const char label[] = "u:object_r:metadata_file:s0";
    memset(&xs, 0, sizeof xs);
    strcpy(xs.name, "security.selinux");
    strcpy(xs.path, sec_metadata_subdir);
    memcpy(xs.val, label, sizeof label);
    xs.size = (uint32_t)sizeof label;
    (void)hub_ext4_rpc(FL_EXT4_XSET, 1, 0, &xs, sizeof xs);
    return attach_typed_mount(sec_metadata_target, sec_metadata_target, GM_EXT4, 2u | 4u | 1024u);
}

static struct guest_bind *sec_mount_entry(const char *path) {
    struct guest_bind *m = path ? covering_mount(path, 0) : NULL;
    if (m && m->mount_kind == GM_EXT4)
        return m;
    // Lazy fallback also covers processes that forked before the boot mount or
    // inherited a GM_TMPFS /metadata entry: stack the shared GM_EXT4 mount on top.
    if (path && below(path, sec_metadata_target) && guest_mount_capable() &&
        !fs_view->root[0] && !sec_metadata_boot_mount())
        m = covering_mount(path, 0);
    return m && m->mount_kind == GM_EXT4 ? m : NULL;
}

static long sec_stat_guest(const char *guest_path, int follow, struct fl_ext4_stat *out) {
    struct guest_bind *m = sec_mount_entry(guest_path);
    if (!m)
        return -ENOENT;
    char rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m, guest_path, rel);
    return rc ? rc : sec_stat_rel(rel, follow, out);
}

static long sec_access_st(const struct fl_ext4_stat *st, unsigned want, unsigned flags) {
    struct file fake = {NULL, NULL, 0, st->mode};
    return access_mode_as(&fake, want, (int)flags, st->uid, st->gid);
}

static long sec_parent_guest_path(const char *path, char out[512]) {
    strcpy(out, path);
    size_t n = strlen(out);
    while (n > 1 && out[n - 1] == '/')
        out[--n] = 0;
    char *slash = strrchr(out, '/');
    if (!slash)
        return -ENOENT;
    if (slash == out)
        slash[1] = 0;
    else
        *slash = 0;
    return 0;
}

static long sec_parent_access(const char *path, unsigned want) {
    char pg[512];
    long rc = sec_parent_guest_path(path, pg);
    if (rc)
        return rc;
    struct fl_ext4_stat pst;
    rc = sec_stat_guest(pg, 1, &pst);
    if (rc)
        return rc;
    if ((pst.mode & 0170000) != 0040000)
        return -ENOTDIR;
    return sec_access_st(&pst, want, 0x200);
}

static long sec_block_stat_copy(uint64_t dst) {
    uint64_t st[16] = {0};
    st[0] = (1UL << 8) | 2;
    st[1] = 0x72616d32u;
    st[2] = 0060660u | (1UL << 32);
    st[4] = (1UL << 8) | 2;
    st[7] = 4096;
    return copyout((long)dst, st, sizeof st) < 0 ? -EFAULT : 0;
}

static long sec_open_guest_fd(unsigned kind, uint64_t ticket, const char *path,
                              const char *rel, unsigned mode, uint64_t flags) {
    struct sec_vfs_open *o = calloc(1, sizeof *o);
    if (!o)
        return -ENOMEM;
    strcpy(o->path, kind == SEC_KIND_BLK ? sec_ram2_path : path);
    if (rel)
        strcpy(o->rel, rel);
    o->ticket = ticket;
    o->kind = kind;
    o->node.path = o->path;
    o->node.data = &sec_vfs_marker;
    o->node.mode = mode;
    o->node.size = 0;
    int fd = fd_find(3, 0);
    if (fd >= MAXFD || fd >= (int)guest_nofile_limit()) {
        free(o);
        return -EMFILE;
    }
    if (zx_event_create(0, &handles[fd].event)) {
        free(o);
        return -ENOMEM;
    }
    zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_1);
    fd_set_file(fd, &o->node);
    handles[fd].flags = (unsigned)flags & (0x200000u | 0x800u | 3u | FL_EXT4_O_APPEND);
    handles[fd].cloexec = (unsigned)flags & 0x80000u;
    handles[fd].pos = 0;
    return fd;
}

static long sec_fd_fstat(struct sec_vfs_open *o, uint64_t dst) {
    if (o->kind == SEC_KIND_BLK)
        return sec_block_stat_copy(dst);
    struct fl_ext4_stat st;
    long rc = hub_ext4_rpc(FL_EXT4_STAT, o->ticket, 0, &st, 0);
    if (rc)
        return rc;
    o->node.mode = st.mode;
    o->node.size = (size_t)st.size;
    uint64_t st16[16];
    fl_ext4_fill_linux_stat(&st, st16);
    st16[0] = (1ULL << 8) | 2;
    return copyout((long)dst, st16, sizeof st16) < 0 ? -EFAULT : 0;
}

static long sec_fd_lseek(struct sec_vfs_open *o, unsigned dfd, uint64_t *x) {
    if (handles[dfd].flags & 0x200000u)
        return -EBADF;
    int64_t off = (int64_t)x[1];
    uint64_t whence = x[2], base = 0;
    if (whence > 4)
        return -EINVAL;
    if (o->kind == SEC_KIND_DIR && whence != 0)
        return -EINVAL;
    if (whence == 3 || whence == 4) {
        uint64_t size;
        if (o->kind == SEC_KIND_BLK) {
            struct fl_ext4_info info;
            long rc = hub_ext4_rpc(FL_EXT4_INFO, 1, 0, &info, sizeof info);
            if (rc)
                return rc;
            size = info.capacity_bytes;
        } else {
            struct fl_ext4_stat st;
            long rc = hub_ext4_rpc(FL_EXT4_STAT, o->ticket, 0, &st, 0);
            if (rc)
                return rc;
            size = st.size;
            o->node.size = (size_t)st.size;
        }
        if (off < 0 || (uint64_t)off >= size)
            return -ENXIO;
        uint64_t target = whence == 3 ? (uint64_t)off : size;
        handles[dfd].pos = (size_t)target;
        return (long)target;
    }
    if (whence == 1)
        base = (uint64_t)handles[dfd].pos;
    else if (whence == 2) {
        if (o->kind == SEC_KIND_BLK) {
            struct fl_ext4_info info;
            long rc = hub_ext4_rpc(FL_EXT4_INFO, 1, 0, &info, sizeof info);
            if (rc)
                return rc;
            base = info.capacity_bytes;
        } else {
            struct fl_ext4_stat st;
            long rc = hub_ext4_rpc(FL_EXT4_STAT, o->ticket, 0, &st, 0);
            if (rc)
                return rc;
            base = st.size;
        }
    }
    uint64_t pos;
    if (off >= 0) {
        if ((uint64_t)off > INT64_MAX - base)
            return -EOVERFLOW;
        pos = base + (uint64_t)off;
    } else {
        if ((uint64_t)(-off) > base)
            return -EINVAL;
        pos = base - (uint64_t)(-off);
    }
    handles[dfd].pos = (size_t)pos;
    return (long)pos;
}

#include "volume-ext4-data.inc"

static long sec_fd_getdents(struct sec_vfs_open *o, unsigned dfd, uint64_t *x) {
    if (o->kind != SEC_KIND_DIR)
        return -ENOTDIR;
    if (handles[dfd].flags & 0x200000u)
        return -EBADF;
    size_t user_max = (size_t)x[2];
    if (!user_max)
        return 0;
    size_t want = user_max + 8 > FL_EXT4_BULK_SIZE ? FL_EXT4_BULK_SIZE : user_max + 8;
    if (want < 16)
        want = 16;
    unsigned char *buf = malloc(FL_EXT4_BULK_SIZE);
    if (!buf)
        return -ENOMEM;
    long n = hub_ext4_rpc(FL_EXT4_READDIR, o->ticket, (uint64_t)handles[dfd].pos, buf, want);
    if (n < 8) {
        free(buf);
        return n < 0 ? n : -EIO;
    }
    size_t bytes = (size_t)n - 8;
    if (bytes > user_max) {
        free(buf);
        return -EINVAL;
    }
    uint64_t next;
    memcpy(&next, buf, 8);
    long rc = bytes ? (copyout((long)x[1], buf + 8, bytes) < 0 ? -EFAULT : 0) : 0;
    if (!rc)
        handles[dfd].pos = (size_t)next;
    free(buf);
    return rc ? rc : (long)bytes;
}

static long sec_fd_meta(struct sec_vfs_open *o, long nr, uint64_t *x) {
    if (o->kind == SEC_KIND_BLK)
        return -EOPNOTSUPP;
    struct fl_ext4_path_arg pa;
    strcpy(pa.path, o->rel);
    if (nr == FL_fchmod) {
        struct fl_ext4_stat st;
        long rc = hub_ext4_rpc(FL_EXT4_STAT, o->ticket, 0, &st, 0);
        if (rc)
            return rc;
        unsigned euid, egid;
        uint64_t caps = guest_access_ids(1, &euid, &egid);
        (void)egid;
        if (st.uid != euid && !(caps & (1ULL << 3)))
            return -EPERM;
        return hub_ext4_rpc(FL_EXT4_CHMOD, 1, x[1] & 07777, &pa, sizeof pa);
    }
    // FL_fchown
    struct fl_ext4_stat st;
    long rc = hub_ext4_rpc(FL_EXT4_STAT, o->ticket, 0, &st, 0);
    if (rc)
        return rc;
    unsigned euid, egid;
    uint64_t caps = guest_access_ids(1, &euid, &egid);
    uint32_t uid = (uint32_t)x[1], gid = (uint32_t)x[2];
    if (!(caps & 1)) {
        if (euid != st.uid || (uid != (uint32_t)-1 && uid != st.uid) ||
            (gid != (uint32_t)-1 && gid != egid && !guest_supplementary_group(gid)))
            return -EPERM;
    }
    struct fl_ext4_chown_arg ca;
    memset(&ca, 0, sizeof ca);
    ca.uid = uid;
    ca.gid = gid;
    strcpy(ca.path, o->rel);
    return hub_ext4_rpc(FL_EXT4_CHOWN, 1, 0, &ca, sizeof ca);
}

static long sec_fd_ioctl(uint64_t cmd, uint64_t argp, int is_block) {
    if (!is_block)
        return -ENOTTY;
    if (!argp)
        return -EFAULT;
    if (cmd == 0x80081272ULL) { // BLKGETSIZE64
        struct fl_ext4_info info;
        long rc = hub_ext4_rpc(FL_EXT4_INFO, 1, 0, &info, sizeof info);
        if (rc)
            return rc;
        return copyout((long)argp, &info.capacity_bytes, 8) < 0 ? -EFAULT : 0;
    }
    if (cmd == 0x1268ULL) { // BLKSSZGET (logical sector size 512)
        uint32_t ssz = 512;
        return copyout((long)argp, &ssz, 4) < 0 ? -EFAULT : 0;
    }
    if (cmd == 0x80081270ULL) { // BLKBSZGET (buffer block size 4096)
        uint32_t bsz = 4096;
        return copyout((long)argp, &bsz, 4) < 0 ? -EFAULT : 0;
    }
    if (cmd == 0x125eULL) { // BLKROGET: writable block device
        uint32_t ro = 0;
        return copyout((long)argp, &ro, 4) < 0 ? -EFAULT : 0;
    }
    return -ENOTTY;
}

static long sec_vfs_fd(const struct file *file, long nr, uint64_t *x) {
    if (!sec_vfs_node(file))
        return -38;
    struct sec_vfs_open *o = (struct sec_vfs_open *)file;
    unsigned fd = (unsigned)x[0];
    unsigned dfd = description(fd);
    unsigned hflags = handles[dfd].flags;
    switch (nr) {
    case FL_fstat:
        return sec_fd_fstat(o, x[1]);
    case FL_lseek:
        return sec_fd_lseek(o, dfd, x);
    case FL_read: case FL_pread64:
        return sec_fd_read(o, dfd, nr, x);
    case FL_write: case FL_pwrite64:
        return sec_fd_write(o, dfd, nr, x);
    case FL_readv: case FL_writev: case FL_preadv: case FL_pwritev:
        return -38; // generic vector loop dispatches scalar read/write
    case FL_getdents64:
        return sec_fd_getdents(o, dfd, x);
    case FL_fsync: case FL_fdatasync:
        if (hflags & 0x200000u)
            return -EBADF;
        if (o->kind == SEC_KIND_BLK)
            return 0; // block writes are synced before returning
        return hub_ext4_rpc(FL_EXT4_FSYNC, o->ticket, 0, NULL, 0);
    case FL_ftruncate: {
        if (hflags & 0x200000u || !(hflags & 3u))
            return -EINVAL;
        if (o->kind != SEC_KIND_FILE)
            return o->kind == SEC_KIND_DIR ? -EISDIR : -EINVAL;
        if ((int64_t)x[1] < 0)
            return -EINVAL;
        long rc = hub_ext4_rpc(FL_EXT4_FTRUNC, o->ticket, x[1], NULL, 0);
        if (!rc && (uint64_t)x[1] > o->node.size)
            o->node.size = (size_t)x[1];
        return rc;
    }
    case FL_fchmod:
    case FL_fchown:
        return sec_fd_meta(o, nr, x);
    case FL_ioctl:
        return sec_fd_ioctl(x[1], x[2], o->kind == SEC_KIND_BLK);
    default:
        return -EOPNOTSUPP;
    }
}

static void sec_vfs_close(const struct file *file) {
    if (!sec_vfs_node(file))
        return;
    FOR_OPEN_FD(int, i, 0)
        if (handles[i].file == file)
            return;
    struct sec_vfs_open *o = (struct sec_vfs_open *)file;
    if (o->ticket)
        (void)hub_ext4_rpc(FL_EXT4_CLOSE, o->ticket, 0, NULL, 0);
    free(o);
}

static long sec_ext4_mount(char *target, uint64_t *x) {
    if (!guest_mount_capable())
        return -EPERM;
    char src[512], opts[512];
    int rc = pathname(src, x[0]);
    if (rc)
        return rc;
    int metadata_src = !strcmp(src, sec_metadata_byname_path);
    if (!metadata_src && strcmp(src, sec_byname_path) && strcmp(src, sec_ram2_path))
        return -ENODEV;
    unsigned long f = x[3];
    if ((f & 0xffff0000UL) == 0xc0ed0000UL)
        f &= 0xffffUL;
    const unsigned long allowed = 32768UL | 1UL | 2 | 4 | 8 | 16 | 32 | 1024 | 2048 |
                                  16384UL | (1UL << 25);
    if (f & ~allowed)
        return -EINVAL;
    if (x[4] && (rc = getpath(opts, x[4])))
        return rc;
    if (fs_view->root[0] && !below(target, fs_view->root))
        return -13;
    if (f & 32UL) {
        struct guest_bind *m = covering_mount(target, 0);
        if (!m || m->mount_kind != GM_EXT4 || strcmp(m->target, target))
            return -EINVAL;
        const unsigned mnt_mask = 1u | 2u | 4u | 8u | 1024u | 2048u | (1u << 25);
        m->mount_flags = (m->mount_flags & ~mnt_mask) | ((unsigned)f & mnt_mask);
        return 0;
    }
    if (metadata_src)
        return !strcmp(target, sec_metadata_target) ? sec_metadata_boot_mount() : -EINVAL;
    struct fl_ext4_info info;
    long ir = hub_ext4_rpc(FL_EXT4_INFO, 1, 0, &info, sizeof info);
    if (ir || !info.capacity_bytes || info.fs_blocks != FL_EXT4_BLOCKS ||
        (!mount_source(target, 0) && !lookup(target) && !workspace(target, 0))) {
        char msg[220];
        int w = snprintf(msg, sizeof msg,
                         "FL_SEC_EXT4_FAIL src=%.40s dst=%.40s ir=%ld cap=%llu blocks=%u exp=%u lk=%d\n",
                         src, target, ir, (unsigned long long)info.capacity_bytes,
                         (unsigned)info.fs_blocks,
                         (unsigned)FL_EXT4_BLOCKS, (int)!!(mount_source(target, 0) || lookup(target) ||
                             workspace(target, 0)));
        if (w > 0)
            zx_debug_write(msg, (size_t)w < sizeof msg ? (size_t)w : sizeof msg - 1);
        if (ir)
            return ir;
        if (!info.capacity_bytes || info.fs_blocks != FL_EXT4_BLOCKS)
            return -EIO;
        return -ENOENT;
    }
    return attach_typed_mount(target, target, GM_EXT4, (unsigned)(f & ~16384UL));
}

static long sec_ext4_statfs(const char *path, uint64_t out) {
    struct guest_bind *m = sec_mount_entry(path);
    if (!m)
        return -38;
    struct guest_statfs info;
    memset(&info, 0, sizeof info);
    long rc = hub_ext4_rpc(FL_EXT4_STATFS, 1, 0, &info, sizeof info);
    if (rc)
        return rc;
    info.type = 0xEF53;
    info.flags = 0x20u | ((unsigned)m->mount_flags & (1u | 2u | 4u | 8u | 1024u));
    return copyout((long)out, &info, sizeof info) < 0 ? -EFAULT : 0;
}

static long sec_ext4_path(const char *path, long nr, uint64_t *x, int follow,
                          int trailing_slash, int access_flags) {
    if (!strcmp(path, sec_byname_path)) {
        if (!follow) {
            if (nr == FL_readlinkat) {
                size_t n = strlen(sec_ram2_path), k = n < x[3] ? n : (size_t)x[3];
                if (!x[3])
                    return -EINVAL;
                return copyout((long)x[2], sec_ram2_path, k) < 0 ? -EFAULT : (long)k;
            }
            if (nr == FL_newfstatat) {
                uint64_t st[16] = {0};
                st[1] = 0x626e616du;
                st[2] = 0120777u | (1UL << 32);
                st[6] = strlen(sec_ram2_path);
                st[7] = 4096;
                return copyout((long)x[2], st, sizeof st) < 0 ? -EFAULT : 0;
            }
            if (nr == FL_faccessat)
                return x[2] ? -EACCES : 0;
            if (nr == FL_openat)
                return (x[2] & 192u) == 192u ? -EEXIST : -ELOOP;
            return -38;
        }
        if (nr == FL_newfstatat || nr == FL_faccessat || nr == FL_openat)
            path = sec_ram2_path;
    }
    if (!strcmp(path, sec_ram2_path)) {
        if (nr == FL_newfstatat)
            return trailing_slash ? -ENOTDIR : sec_block_stat_copy(x[2]);
        if (nr == FL_readlinkat)
            return -EINVAL;
        struct file fake = {sec_ram2_path, NULL, 0, 0060660};
        if (nr == FL_faccessat)
            return access_mode_as(&fake, (unsigned)x[2], access_flags, 0, 0);
        if (nr == FL_openat) {
            if (trailing_slash)
                return -ENOTDIR;
            if ((x[2] & 3u) == 3)
                return -EINVAL;
            if (!(x[2] & 0x200000u)) {
                unsigned want = (x[2] & 3u) == 2 ? 6 : (x[2] & 3u) == 1 ? 2 : 4;
                long ac = access_mode_as(&fake, want, 0x200, 0, 0);
                if (ac)
                    return ac;
            }
            return sec_open_guest_fd(SEC_KIND_BLK, 0, sec_ram2_path, NULL, 0060660, x[2]);
        }
        return -38;
    }

    struct guest_bind *m = sec_mount_entry(path);
    if (!m)
        return -38;
    char rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m, path, rel);
    if (rc)
        return rc;

    if (nr == FL_newfstatat) {
        struct fl_ext4_stat st;
        if ((rc = sec_stat_rel(rel, follow, &st)))
            return rc;
        if (trailing_slash && (st.mode & 0170000) != 0040000)
            return -ENOTDIR;
        uint64_t st16[16];
        fl_ext4_fill_linux_stat(&st, st16);
        st16[0] = (1ULL << 8) | 2;
        return copyout((long)x[2], st16, sizeof st16) < 0 ? -EFAULT : 0;
    }
    if (nr == FL_faccessat) {
        struct fl_ext4_stat st;
        if ((rc = sec_stat_rel(rel, follow, &st)))
            return rc;
        if (trailing_slash && (st.mode & 0170000) != 0040000)
            return -ENOTDIR;
        return sec_access_st(&st, (unsigned)x[2], (unsigned)access_flags);
    }
    if (nr == FL_readlinkat) {
        struct fl_ext4_stat st;
        if ((rc = sec_stat_rel(rel, 0, &st)))
            return rc;
        if ((st.mode & 0170000) != 0120000)
            return -EINVAL;
        if (!x[3])
            return -EINVAL;
        uint32_t max_len = x[3] < FL_EXT4_PATH_MAX ? (uint32_t)x[3] : FL_EXT4_PATH_MAX;
        union {
            struct fl_ext4_path_arg arg;
            unsigned char data[FL_EXT4_PATH_MAX];
        } u;
        memset(&u, 0, sizeof u);
        strcpy(u.arg.path, rel);
        long n = hub_ext4_rpc(FL_EXT4_READLINK, 1, max_len, &u, sizeof u.arg);
        if (n <= 0)
            return n ? n : -EIO;
        size_t count = (size_t)n < x[3] ? (size_t)n : (size_t)x[3];
        return copyout((long)x[2], u.data, count) < 0 ? -EFAULT : (long)count;
    }
    if (nr != FL_openat)
        return -38;
    uint64_t flags = x[2];
    if ((flags & 3u) == 3)
        return -EINVAL;
    struct fl_ext4_stat st;
    long sr = sec_stat_rel(rel, follow, &st);
    int have_st = sr == 0;
    if (!have_st && sr != -ENOENT)
        return sr;
    if (have_st) {
        if (trailing_slash && (st.mode & 0170000) != 0040000)
            return -ENOTDIR;
        if (!follow && (st.mode & 0170000) == 0120000 && !(flags & 0x200000u))
            return (flags & 192u) == 192u ? -EEXIST : -ELOOP;
        if (!(flags & 0x200000u)) {
            unsigned want = (flags & 3u) == 2 ? 6 : (flags & 3u) == 1 ? 2 : 4;
            long ac = sec_access_st(&st, want, 0x200);
            if (ac)
                return ac;
        }
    } else {
        if (!(flags & FL_EXT4_O_CREAT))
            return sr;
        if (trailing_slash)
            return -EISDIR;
        long ac = sec_parent_access(path, 3);
        if (ac)
            return ac;
    }
    union {
        struct fl_ext4_open_arg arg;
        uint64_t ticket;
    } u;
    memset(&u, 0, sizeof u);
    u.arg.flags = (uint32_t)(flags & FL_EXT4_OPEN_MASK);
    u.arg.mode = guest_creation_mode((unsigned)x[3]) & 07777;
    strcpy(u.arg.path, rel);
    long orc = hub_ext4_rpc(FL_EXT4_OPEN, 1, 0, &u, sizeof u.arg);
    if (orc)
        return orc;
    uint64_t ticket = u.ticket;
    if (!have_st) {
        struct fl_ext4_stat fresh;
        if (!sec_stat_rel(rel, 1, &fresh))
            st = fresh;
        else
            memset(&st, 0, sizeof st), st.mode = 0100600;
    }
    return sec_open_guest_fd((st.mode & 0170000) == 0040000 ? SEC_KIND_DIR : SEC_KIND_FILE,
                             ticket, path, rel, st.mode, flags);
}

static long sec_ext4_mkdir(char *path, unsigned mode) {
    struct guest_bind *m = sec_mount_entry(path);
    if (!m)
        return -38;
    char rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m, path, rel);
    if (rc)
        return rc;
    if (!strcmp(rel, ".") || !strcmp(path, m->target))
        return -EEXIST;
    if ((rc = sec_parent_access(path, 3)))
        return rc;
    struct fl_ext4_path_arg pa;
    strcpy(pa.path, rel);
    return hub_ext4_rpc(FL_EXT4_MKDIR, 1, mode & 0777, &pa, sizeof pa);
}

static long sec_ext4_meta(const char *path, long nr, uint64_t *x) {
    struct guest_bind *m = sec_mount_entry(path);
    if (!m)
        return -38;
    char rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m, path, rel);
    if (rc)
        return rc;
    if (nr == FL_unlinkat) {
        if (!strcmp(rel, ".") || !strcmp(path, m->target))
            return x[2] ? -EBUSY : -EISDIR;
        if ((rc = sec_parent_access(path, 3)))
            return rc;
        struct fl_ext4_stat pst, tst;
        char pg[512];
        if (!sec_parent_guest_path(path, pg) && !sec_stat_guest(pg, 1, &pst) &&
            (pst.mode & 01000) && !sec_stat_rel(rel, 0, &tst)) {
            unsigned euid, egid;
            uint64_t caps = guest_access_ids(1, &euid, &egid);
            (void)egid;
            if (euid != pst.uid && euid != tst.uid && !(caps & (1ULL << 3)))
                return -EACCES;
        }
        struct fl_ext4_path_arg pa;
        strcpy(pa.path, rel);
        return hub_ext4_rpc(FL_EXT4_UNLINK, 1, x[2] ? FL_EXT4_AT_REMOVEDIR : 0, &pa, sizeof pa);
    }
    if (nr == FL_fchmodat) {
        struct fl_ext4_stat st;
        if ((rc = sec_stat_rel(rel, 1, &st)))
            return rc;
        unsigned euid, egid;
        uint64_t caps = guest_access_ids(1, &euid, &egid);
        (void)egid;
        if (st.uid != euid && !(caps & (1ULL << 3)))
            return -EPERM;
        struct fl_ext4_path_arg pa;
        strcpy(pa.path, rel);
        return hub_ext4_rpc(FL_EXT4_CHMOD, 1, x[2] & 07777, &pa, sizeof pa);
    }
    // FL_fchownat
    if (x[4] & ~(0x100UL | 0x1000UL))
        return -EINVAL;
    int nofollow = (x[4] & 0x100) != 0;
    struct fl_ext4_stat st;
    if ((rc = sec_stat_rel(rel, !nofollow, &st)))
        return rc;
    unsigned euid, egid;
    uint64_t caps = guest_access_ids(1, &euid, &egid);
    uint32_t uid = (uint32_t)x[2], gid = (uint32_t)x[3];
    if (!(caps & 1)) {
        if (euid != st.uid || (uid != (uint32_t)-1 && uid != st.uid) ||
            (gid != (uint32_t)-1 && gid != egid && !guest_supplementary_group(gid)))
            return -EPERM;
    }
    struct fl_ext4_chown_arg ca;
    memset(&ca, 0, sizeof ca);
    ca.uid = uid;
    ca.gid = gid;
    ca.flags = nofollow ? FL_EXT4_AT_SYMLINK_NOFOLLOW : 0;
    strcpy(ca.path, rel);
    return hub_ext4_rpc(FL_EXT4_CHOWN, 1, 0, &ca, sizeof ca);
}

static long sec_ext4_rename(char *oldp, char *newp, unsigned nflags) {
    struct guest_bind *m1 = sec_mount_entry(oldp), *m2 = sec_mount_entry(newp);
    if (!m1 && !m2)
        return -38;
    if (!m1 || !m2)
        return -EXDEV;
    if (nflags > 7)
        return -EINVAL;
    char old_rel[FL_EXT4_PATH_MAX], new_rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m1, oldp, old_rel);
    if (!rc)
        rc = sec_rel_for_mount(m2, newp, new_rel);
    if (rc)
        return rc;
    if (!strcmp(old_rel, ".") || !strcmp(new_rel, ".") ||
        !strcmp(oldp, m1->target) || !strcmp(newp, m2->target))
        return -EBUSY;
    if ((rc = sec_parent_access(oldp, 3)) || (rc = sec_parent_access(newp, 3)))
        return rc;
    struct fl_ext4_rename_arg ra;
    memset(&ra, 0, sizeof ra);
    strcpy(ra.old_path, old_rel);
    strcpy(ra.new_path, new_rel);
    return hub_ext4_rpc(FL_EXT4_RENAME, 1, nflags, &ra, sizeof ra);
}

static long sec_ext4_symlink(char *target, char *linkpath) {
    struct guest_bind *m = sec_mount_entry(linkpath);
    if (!m)
        return -38;
    char rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m, linkpath, rel);
    if (rc)
        return rc;
    if (!target[0] || strlen(target) >= FL_EXT4_PATH_MAX)
        return target[0] ? -ENAMETOOLONG : -ENOENT;
    if (!strcmp(rel, "."))
        return -EEXIST;
    if ((rc = sec_parent_access(linkpath, 3)))
        return rc;
    struct fl_ext4_symlink_arg sa;
    memset(&sa, 0, sizeof sa);
    strcpy(sa.target, target);
    strcpy(sa.path, rel);
    return hub_ext4_rpc(FL_EXT4_SYMLINK, 1, 0, &sa, sizeof sa);
}

static long sec_ext4_utimes_try(int dirfd, uintptr_t name, uintptr_t input, unsigned flags) {
    char path[512];
    if (name) {
        if (pathname(path, name) || !path[0])
            return -38;
        int follow = !(flags & 0x100);
        int rc = fs_view->root[0] ? rooted_path(dirfd, path, follow) : resolve_at(dirfd, path);
        if (rc)
            return -38;
        if (!fs_view->root[0] && expand_links(path, follow))
            return -38;
    } else {
        const struct file *f = by_fd(dirfd);
        if (!sec_vfs_node(f))
            return -38;
        strcpy(path, f->path);
    }
    struct guest_bind *m = sec_mount_entry(path);
    if (!m)
        return -38;
    if (flags & ~(0x100u | 0x1000u))
        return -EINVAL;
    char rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m, path, rel);
    if (rc)
        return rc;
    struct { int64_t sec, nsec; } t[2] = {{0, FL_EXT4_UTIME_NOW}, {0, FL_EXT4_UTIME_NOW}};
    if (input && __arch_copy_from_user(t, (const void *)input, sizeof t))
        return -EFAULT;
    struct fl_ext4_utimes_arg ua;
    memset(&ua, 0, sizeof ua);
    ua.sec0 = t[0].sec;
    ua.nsec0 = t[0].nsec;
    ua.sec1 = t[1].sec;
    ua.nsec1 = t[1].nsec;
    ua.flags = flags & 0x100u;
    strcpy(ua.path, rel);
    return hub_ext4_rpc(FL_EXT4_UTIMES, 1, 0, &ua, sizeof ua);
}

static long sec_ext4_xattr(const char *path, const char *key, long nr, uint64_t *x,
                           int list, int follow) {
    struct guest_bind *m = sec_mount_entry(path);
    if (!m)
        return -38;
    char rel[FL_EXT4_PATH_MAX];
    long rc = sec_rel_for_mount(m, path, rel);
    if (rc)
        return rc;
    struct fl_ext4_stat st;
    if ((rc = sec_stat_rel(rel, follow, &st)))
        return rc == -ENOENT ? -38 : rc;

    if (list) {
        if ((rc = sec_access_st(&st, 4, 0x200)))
            return rc;
        uint64_t user_max = x[2];
        uint32_t max_out = user_max > FL_EXT4_BULK_SIZE ? FL_EXT4_BULK_SIZE : (uint32_t)user_max;
        union {
            struct fl_ext4_xget_arg arg;
            unsigned char data[FL_EXT4_BULK_SIZE];
        } u;
        memset(&u, 0, sizeof u);
        u.arg.max_out = max_out;
        u.arg.flags = follow ? 0 : FL_EXT4_AT_SYMLINK_NOFOLLOW;
        strcpy(u.arg.path, rel);
        long n = hub_ext4_rpc(FL_EXT4_XLIST, 1, 0, &u, sizeof u.arg);
        if (n <= 0)
            return n;
        if (max_out && copyout((long)x[1], u.data, (size_t)n) < 0)
            return -EFAULT;
        return n;
    }
    if (nr == FL_getxattr || nr == FL_lgetxattr || nr == FL_fgetxattr) {
        if ((rc = sec_access_st(&st, 4, 0x200)))
            return rc;
        uint64_t user_max = x[3];
        uint32_t max_out = user_max > FL_EXT4_BULK_SIZE ? FL_EXT4_BULK_SIZE : (uint32_t)user_max;
        union {
            struct fl_ext4_xget_arg arg;
            unsigned char data[FL_EXT4_BULK_SIZE];
        } u;
        memset(&u, 0, sizeof u);
        u.arg.max_out = max_out;
        u.arg.flags = follow ? 0 : FL_EXT4_AT_SYMLINK_NOFOLLOW;
        strcpy(u.arg.name, key);
        strcpy(u.arg.path, rel);
        long n = hub_ext4_rpc(FL_EXT4_XGET, 1, 0, &u, sizeof u.arg);
        if (n == -ENOENT)
            return -ENODATA;
        if (n <= 0)
            return n;
        if (max_out && copyout((long)x[2], u.data, (size_t)n) < 0)
            return -EFAULT;
        return n;
    }
    unsigned euid, egid;
    uint64_t caps = guest_access_ids(1, &euid, &egid);
    (void)egid;
    if (st.uid != euid && !(caps & (1ULL << 3)))
        return -EPERM;
    if (nr == FL_removexattr || nr == FL_lremovexattr || nr == FL_fremovexattr) {
        struct fl_ext4_xget_arg xa;
        memset(&xa, 0, sizeof xa);
        xa.flags = follow ? 0 : FL_EXT4_AT_SYMLINK_NOFOLLOW;
        strcpy(xa.name, key);
        strcpy(xa.path, rel);
        return hub_ext4_rpc(FL_EXT4_XREMOVE, 1, 0, &xa, sizeof xa);
    }
    // setxattr variants
    size_t size = (size_t)x[3];
    if (size > FL_EXT4_XATTR_VALUE_MAX)
        return -E2BIG;
    unsigned xflags = (unsigned)x[4];
    if (xflags > 2)
        return -EINVAL;
    struct fl_ext4_xset_arg sa;
    memset(&sa, 0, sizeof sa);
    sa.size = (uint32_t)size;
    sa.flags = xflags | (follow ? 0u : (uint32_t)FL_EXT4_AT_SYMLINK_NOFOLLOW);
    strcpy(sa.name, key);
    strcpy(sa.path, rel);
    if (size && __arch_copy_from_user(sa.val, (const void *)x[2], size))
        return -EFAULT;
    return hub_ext4_rpc(FL_EXT4_XSET, 1, 0, &sa, sizeof sa);
}
