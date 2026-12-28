// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Pure Linux 6.6 syslog(2) and quotactl(2) logic shared by runner glue and host tests.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define KQ_EPERM 1
#define KQ_ENOENT 2
#define KQ_ESRCH 3
#define KQ_EIO 5
#define KQ_EFAULT 14
#define KQ_ENODEV 19
#define KQ_EINVAL 22
#define KQ_EOPNOTSUPP 95
#define KQ_ENOSYS 38

#define KLOG_BUFFER_SIZE 65536u
#define KLOG_CAP_SYSLOG (1ULL << 34)
#define KLOG_CAP_SYS_ADMIN (1ULL << 21)

enum {
    SYSLOG_CLOSE = 0, SYSLOG_OPEN = 1, SYSLOG_READ = 2, SYSLOG_READ_ALL = 3,
    SYSLOG_READ_CLEAR = 4, SYSLOG_CLEAR = 5, SYSLOG_CONSOLE_OFF = 6,
    SYSLOG_CONSOLE_ON = 7, SYSLOG_CONSOLE_LEVEL = 8, SYSLOG_SIZE_UNREAD = 9,
    SYSLOG_SIZE_BUFFER = 10
};

struct klog_state {
    size_t read_off;
    size_t clear_off;
    size_t prev_len;
    unsigned console_on;
    unsigned console_level;
    unsigned saved_level;
};

// Output callback returns 0 on full write and negative on fault.
typedef int (*klog_out_fn)(void *ctx, const void *src, size_t n);

static inline long klog_syslog_exec(struct klog_state *st, int type, int len, int buf_nonnull,
                             const char *snap, size_t snap_len, size_t buf_size,
                             int dmesg_restrict, int has_cap,
                             klog_out_fn out, void *ctx) {
    // Linux do_syslog() runs check_syslog_permissions() before the action switch.
    int restricted = dmesg_restrict || (type != SYSLOG_READ_ALL && type != SYSLOG_SIZE_BUFFER);
    if (restricted && !has_cap)
        return -KQ_EPERM;
    if (type < 0 || type > SYSLOG_SIZE_BUFFER)
        return -KQ_EINVAL;
    if (snap_len < st->prev_len) {
        // Ring wrapped and dropped old records; restart byte cursors at oldest retained data.
        st->read_off = 0;
        st->clear_off = 0;
    }
    st->prev_len = snap_len;
    if (st->read_off > snap_len)
        st->read_off = snap_len;
    if (st->clear_off > snap_len)
        st->clear_off = snap_len;

    switch (type) {
    case SYSLOG_CLOSE:
    case SYSLOG_OPEN:
        return 0;
    case SYSLOG_READ: {
        if (!buf_nonnull || len < 0)
            return -KQ_EINVAL;
        if (!len)
            return 0;
        size_t avail = snap_len - st->read_off;
        size_t n = avail < (size_t)len ? avail : (size_t)len;
        if (!n)
            return 0;
        if (out(ctx, snap + st->read_off, n) < 0)
            return -KQ_EFAULT;
        st->read_off += n;
        return (long)n;
    }
    case SYSLOG_READ_CLEAR:
    case SYSLOG_READ_ALL: {
        if (!buf_nonnull || len < 0)
            return -KQ_EINVAL;
        if (!len)
            return 0;
        size_t off = st->clear_off;
        size_t avail = snap_len - off;
        size_t n = avail < (size_t)len ? avail : (size_t)len;
        if (!n)
            return 0;
        if (out(ctx, snap + off, n) < 0)
            return -KQ_EFAULT;
        if (type == SYSLOG_READ_CLEAR)
            st->clear_off = off + n;
        return (long)n;
    }
    case SYSLOG_CLEAR:
        st->clear_off = snap_len;
        return 0;
    case SYSLOG_CONSOLE_OFF:
        if (!st->saved_level)
            st->saved_level = st->console_level ? st->console_level : 7;
        st->console_level = 1;
        st->console_on = 0;
        return 0;
    case SYSLOG_CONSOLE_ON:
        if (st->saved_level) {
            st->console_level = st->saved_level;
            st->saved_level = 0;
        }
        st->console_on = 1;
        return 0;
    case SYSLOG_CONSOLE_LEVEL:
        if (len < 1 || len > 8)
            return -KQ_EINVAL;
        st->console_level = (unsigned)len;
        st->saved_level = 0;
        st->console_on = 1;
        return 0;
    case SYSLOG_SIZE_UNREAD:
        return (long)(snap_len - st->read_off);
    case SYSLOG_SIZE_BUFFER:
        return (long)buf_size;
    default:
        return -KQ_EINVAL;
    }
}

// Linux fs/quota/quota.c subcommands (SUBCMDSHIFT=8, SUBCMDMASK=0xff).
#define KQ_SUBCMD_MASK 0xffu
#define KQ_Q_SYNC 0x800001u
#define KQ_Q_QUOTAON 0x800002u
#define KQ_Q_QUOTAOFF 0x800003u
#define KQ_Q_GETFMT 0x800004u
#define KQ_Q_GETINFO 0x800005u
#define KQ_Q_SETINFO 0x800006u
#define KQ_Q_GETQUOTA 0x800007u
#define KQ_Q_SETQUOTA 0x800008u
#define KQ_Q_GETNEXTQUOTA 0x800009u

// Linux 6.6 uapi/linux/quota.h native arm64 layouts (all u64 first, u32 tail).
struct kq_if_dqinfo {
    uint64_t bgrace, igrace;
    uint32_t flags, valid;
};
struct kq_if_dqblk {
    uint64_t bhardlimit, bsoftlimit, curspace, ihardlimit;
    uint64_t isoftlimit, curinodes, btime, itime;
    uint32_t valid;
};
struct kq_if_nextdqblk {
    uint64_t bhardlimit, bsoftlimit, curspace, ihardlimit;
    uint64_t isoftlimit, curinodes, btime, itime;
    uint32_t valid, id;
};
_Static_assert(sizeof(struct kq_if_dqinfo) == 24 && offsetof(struct kq_if_dqinfo, flags) == 16,
               "arm64 if_dqinfo ABI");
_Static_assert(sizeof(struct kq_if_dqblk) == 72 && offsetof(struct kq_if_dqblk, valid) == 64,
               "arm64 if_dqblk ABI");
_Static_assert(sizeof(struct kq_if_nextdqblk) == 72 &&
               offsetof(struct kq_if_nextdqblk, valid) == 64 &&
               offsetof(struct kq_if_nextdqblk, id) == 68,
               "arm64 if_nextdqblk ABI");

#define KQ_IF_DQINFO_SIZE ((unsigned)sizeof(struct kq_if_dqinfo))
#define KQ_IF_DQBLK_SIZE ((unsigned)sizeof(struct kq_if_dqblk))
#define KQ_IF_NEXTDQBLK_SIZE ((unsigned)sizeof(struct kq_if_nextdqblk))

#define KQ_QIF_ALL 0x3fu

struct fl_quotactl_msg {
    uint32_t cmd, id, in_len, out_len, flags;
    char special[128];
    unsigned char data[256];
};
#define KQ_MSG_F_ADDR_NULL 1u
_Static_assert(sizeof(struct fl_quotactl_msg) <= 512, "quotactl rpc payload fits hub request path");

// kind: 0 unsupported (-EINVAL), 1 fixed-size struct/no-addr op, 2 Q_QUOTAON path string.
static inline int kquota_cmd_sizes(unsigned cmd, unsigned *in_sz, unsigned *out_sz, int *kind) {
    *in_sz = *out_sz = 0;
    *kind = 0;
    switch (cmd >> 8) {
    case KQ_Q_SYNC:
    case KQ_Q_QUOTAOFF:
        *kind = 1;
        return 1;
    case KQ_Q_QUOTAON:
        *kind = 2;
        return 1;
    case KQ_Q_GETFMT:
        *out_sz = 4;
        break;
    case KQ_Q_GETINFO:
        *out_sz = KQ_IF_DQINFO_SIZE;
        break;
    case KQ_Q_SETINFO:
        *in_sz = KQ_IF_DQINFO_SIZE;
        break;
    case KQ_Q_GETQUOTA:
        *out_sz = KQ_IF_DQBLK_SIZE;
        break;
    case KQ_Q_SETQUOTA:
        *in_sz = KQ_IF_DQBLK_SIZE;
        break;
    case KQ_Q_GETNEXTQUOTA:
        *out_sz = KQ_IF_NEXTDQBLK_SIZE;
        break;
    default:
        return 0;
    }
    *kind = 1;
    return 1;
}

// Map guest block paths to volume native block device nodes. Unknown block names
// have no mounted superblock in volume (-ENODEV, matching quotactl_block/user_get_super).
// Only exact basenames under /dev or /dev/block/... match; userdata_backup etc. never alias.
static inline int kquota_dev_path(const char *special, const char *name) {
    if (!special || !*special || !name)
        return 0;
    const char *base = strrchr(special, '/');
    if (!base || strcmp(base + 1, name))
        return 0;
    size_t plen = (size_t)(base - special);
    return (plen == 4 && !strncmp(special, "/dev", 4)) ||
           (plen >= 10 && !strncmp(special, "/dev/block/", 11));
}
static inline const char *kquota_map_special(const char *special) {
    if (!special || !*special)
        return NULL;
    if (!strcmp(special, "/dev/ram0") || kquota_dev_path(special, "ram0") ||
        kquota_dev_path(special, "userdata"))
        return "/dev/ram0";
    if (!strcmp(special, "/dev/ram1") || kquota_dev_path(special, "ram1") ||
        kquota_dev_path(special, "private"))
        return "/dev/ram1";
    if (!strcmp(special, "/dev/ram2") || kquota_dev_path(special, "ram2") ||
        kquota_dev_path(special, "secure_storage"))
        return "/dev/ram2";
    return NULL;
}

// Linux check_quotactl_permission(). Caller already validated type < MAXQUOTAS(3).
// in_group is in_egroup_p(id) for GRPQUOTA (supplementary groups included).
static inline long kquota_check_perm_ex(unsigned cmd, unsigned id, unsigned type,
                                 uint64_t eff_caps, unsigned euid, unsigned egid, int in_group) {
    switch (cmd >> 8) {
    case KQ_Q_GETFMT:
    case KQ_Q_SYNC:
    case KQ_Q_GETINFO:
        return 0;
    case KQ_Q_GETQUOTA:
        if ((type == 0 && id == euid) || (type == 1 && (id == egid || in_group)))
            return 0;
        break;
    default:
        break;
    }
    return (eff_caps & KLOG_CAP_SYS_ADMIN) ? 0 : -KQ_EPERM;
}

static inline long kquota_check_perm(unsigned cmd, unsigned id, unsigned type,
                              uint64_t eff_caps, unsigned euid, unsigned egid) {
    return kquota_check_perm_ex(cmd, id, type, eff_caps, euid, egid, 0);
}

// Pure volume-side executor. Never forwards guest pointers to the kernel: all
// buffers and strings passed to kcall live in this process.
typedef long (*kquota_kcall_fn)(unsigned cmd, const char *special, unsigned id, void *addr);

static inline long kquota_serve_native(unsigned cmd, unsigned id, unsigned in_len,
                                int addr_null, const char *guest_special,
                                unsigned char *io, unsigned io_cap,
                                kquota_kcall_fn kcall) {
    unsigned type = cmd & KQ_SUBCMD_MASK;
    if (type >= 3)
        return -KQ_EINVAL;
    unsigned in_sz = 0, out_sz = 0;
    int kind = 0;
    if (!kquota_cmd_sizes(cmd, &in_sz, &out_sz, &kind))
        return -KQ_EINVAL;
    if (kind == 1 && in_len != in_sz)
        return -KQ_EINVAL;

    const char *native_special = NULL;
    if (guest_special && guest_special[0]) {
        native_special = kquota_map_special(guest_special);
        if (!native_special)
            return -KQ_ENODEV;
    } else if ((cmd >> 8) != KQ_Q_SYNC) {
        return -KQ_ENODEV;
    }

    unsigned char abuf[128];
    memset(abuf, 0, sizeof abuf);
    if (kind == 2) {
        if (addr_null)
            return -KQ_EFAULT;
        if (!in_len)
            return -KQ_ENOENT; // user_path_at("") -> -ENOENT, only NULL addr is -EFAULT
        if (in_len >= 255 || in_len > io_cap)
            return -KQ_EINVAL;
        char qpath[256];
        memcpy(qpath, io, in_len);
        qpath[in_len] = 0;
        return kcall(cmd, native_special, id, qpath);
    }
    if (in_sz) {
        if (addr_null)
            return -KQ_EFAULT;
        if (in_sz > io_cap || in_sz > sizeof abuf)
            return -KQ_EINVAL;
        memcpy(abuf, io, in_sz);
    }
    void *arg = (in_sz || out_sz) ? abuf : NULL;
    long rc = kcall(cmd, native_special, id, arg);
    if (rc < 0)
        return rc; // Preserve native Linux errno verbatim (e.g. -ENOSYS, -ESRCH).
    if (out_sz) {
        if (addr_null)
            return -KQ_EFAULT;
        if (out_sz > io_cap || out_sz > sizeof abuf)
            return -KQ_EINVAL;
        memcpy(io, abuf, out_sz);
        return (long)out_sz;
    }
    return 0;
}
