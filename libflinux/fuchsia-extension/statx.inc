// SPDX-License-Identifier: GPL-2.0-only
// Linux AArch64 statx. Reuse the same liblinux lookup and descriptor ownership
// as newfstatat. Only report timestamps known to the backing workspace.
struct fl_statx {
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid;
    uint16_t mode, spare;
    uint64_t ino, size, blocks, attributes_mask;
    struct fl_timespec atime, btime, ctime, mtime;
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
    uint64_t reserved[14];
};
_Static_assert(sizeof(struct fl_statx) == 256 && offsetof(struct fl_statx, ino) == 32 &&
               offsetof(struct fl_statx, dev_major) == 136, "ARM64 statx layout");

static long guest_statx(int fd, const char *path, unsigned flags, unsigned mask, void *out) {
    // AT_SYMLINK_NOFOLLOW, AT_NO_AUTOMOUNT, AT_EMPTY_PATH and AT_STATX_SYNC_TYPE.
    if ((flags & ~0x7900U) || (flags & 0x6000) == 0x6000 || (mask & 0x80000000U))
        return -22;
#ifdef FL_CORE_IMAGES
    extern _Thread_local uint64_t fl_install_attrs[2];
    fl_install_attrs[0] = fl_install_attrs[1] = 0;
#endif
    uint64_t st[16] = {0};
    extern _Thread_local uint32_t fl_stat_time_mask;
    fl_stat_time_mask = 0;
    int rc = liblinux_ksys_fstatat(fd, path, (struct stat *)st, flags & 0x1900);
    if (rc)
        return rc;
    struct fl_statx sx = {
#ifdef FL_CORE_IMAGES
        .attributes = fl_install_attrs[0], .attributes_mask = fl_install_attrs[1],
#endif
        .mask = 0x71f | fl_stat_time_mask,
        .atime = {(int64_t)st[9], st[10]},
        .mtime = {(int64_t)st[11], st[12]},
        .ctime = {(int64_t)st[13], st[14]},
        .blksize = st[7], .nlink = st[2] >> 32, .mode = st[2],
        .uid = st[3], .gid = st[3] >> 32, .ino = st[1], .size = st[6], .blocks = st[8],
        .rdev_major = (st[4] >> 8) & 0xfff,
        .rdev_minor = (st[4] & 255) | ((st[4] >> 12) & 0xfff00),
        .dev_major = (st[0] >> 8) & 0xfff,
        .dev_minor = (st[0] & 255) | ((st[0] >> 12) & 0xfff00),
    };
    return __arch_copy_to_user(out, &sx, sizeof sx) ? -14 : 0;
}
