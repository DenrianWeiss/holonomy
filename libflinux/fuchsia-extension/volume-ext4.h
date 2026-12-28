// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "fsinfo.h"

// Wire protocol for the supervisor-owned ext4 volume mounted on native ram2
// (/fl-secure). Shared by volume.c, volume-rpc.c, the hub forwarder and guest VFS.
// Guest paths never cross into native lookup: only validated relative paths
// (without leading '/', without '.'/'..' components other than root ".") are used.

#define FL_EXT4_BLOCKS 32768
#define FL_EXT4_PATH_MAX 1024u
#define FL_EXT4_TICKET_BASE 0x100000ULL
#define FL_EXT4_FIRST_OP 50u
#define FL_EXT4_LAST_OP 73u
#define FL_EXT4_BULK_SIZE 16384u
#define FL_EXT4_XATTR_VALUE_MAX 2936u

enum {
    FL_EXT4_INFO = 50,
    FL_EXT4_BREAD = 51,
    FL_EXT4_BWRITE = 52,
    FL_EXT4_STAT = 53,
    FL_EXT4_OPEN = 54,
    FL_EXT4_READ = 55,
    FL_EXT4_WRITE = 56,
    FL_EXT4_CLOSE = 57,
    FL_EXT4_FSYNC = 58,
    FL_EXT4_FTRUNC = 59,
    FL_EXT4_READDIR = 60,
    FL_EXT4_MKDIR = 61,
    FL_EXT4_UNLINK = 62,
    FL_EXT4_CHMOD = 63,
    FL_EXT4_CHOWN = 64,
    FL_EXT4_UTIMES = 65,
    FL_EXT4_RENAME = 66,
    FL_EXT4_SYMLINK = 67,
    FL_EXT4_STATFS = 68,
    FL_EXT4_XGET = 69,
    FL_EXT4_XLIST = 70,
    FL_EXT4_XSET = 71,
    FL_EXT4_XREMOVE = 72,
    FL_EXT4_READLINK = 73
};

// Linux arm64 asm-generic open flag values (Zircon sysroot <fcntl.h> differs).
#define FL_EXT4_O_ACCMODE 3u
#define FL_EXT4_O_CREAT 0x40u
#define FL_EXT4_O_EXCL 0x80u
#define FL_EXT4_O_TRUNC 0x200u
#define FL_EXT4_O_APPEND 0x400u
#define FL_EXT4_O_NONBLOCK 0x800u
#define FL_EXT4_O_LARGEFILE 0x8000u
#define FL_EXT4_O_DIRECTORY 0x10000u
#define FL_EXT4_O_NOFOLLOW 0x20000u
#define FL_EXT4_O_PATH 0x200000u
#define FL_EXT4_OPEN_MASK (FL_EXT4_O_ACCMODE | FL_EXT4_O_CREAT | FL_EXT4_O_EXCL | \
    FL_EXT4_O_TRUNC | FL_EXT4_O_APPEND | FL_EXT4_O_NONBLOCK | FL_EXT4_O_LARGEFILE | \
    FL_EXT4_O_DIRECTORY | FL_EXT4_O_NOFOLLOW | FL_EXT4_O_PATH)

#define FL_EXT4_AT_SYMLINK_NOFOLLOW 0x100u
#define FL_EXT4_AT_REMOVEDIR 0x200u
#define FL_EXT4_UTIME_NOW 0x3fffffffLL
#define FL_EXT4_UTIME_OMIT 0x3ffffffeLL

struct fl_ext4_info {
    uint64_t capacity_bytes, block_size, fs_blocks, flags;
};

// Huawei 6.6 kstat fields are converted explicitly by offset on the native side.
struct fl_ext4_stat {
    uint64_t ino, size, blocks, atime_sec, atime_nsec;
    uint64_t mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    uint32_t mode, nlink, uid, gid, rdev, dev, blksize, pad;
};

struct fl_ext4_path_arg {
    char path[FL_EXT4_PATH_MAX];
};
struct fl_ext4_open_arg {
    uint32_t flags, mode;
    char path[FL_EXT4_PATH_MAX];
};
struct fl_ext4_chown_arg {
    uint32_t uid, gid, flags, pad;
    char path[FL_EXT4_PATH_MAX];
};
struct fl_ext4_utimes_arg {
    int64_t sec0, nsec0, sec1, nsec1;
    uint32_t flags, pad;
    char path[FL_EXT4_PATH_MAX];
};
struct fl_ext4_rename_arg {
    char old_path[FL_EXT4_PATH_MAX], new_path[FL_EXT4_PATH_MAX];
};
struct fl_ext4_symlink_arg {
    char target[FL_EXT4_PATH_MAX], path[FL_EXT4_PATH_MAX];
};
struct fl_ext4_xget_arg {
    uint32_t max_out, flags;
    char name[128];
    char path[FL_EXT4_PATH_MAX];
};
struct fl_ext4_xset_arg {
    uint32_t size, flags;
    char name[128];
    char path[FL_EXT4_PATH_MAX];
    unsigned char val[FL_EXT4_XATTR_VALUE_MAX];
};

_Static_assert(sizeof(struct fl_ext4_info) == 32, "ext4 info wire size");
_Static_assert(sizeof(struct fl_ext4_stat) == 104, "ext4 stat wire size");
_Static_assert(sizeof(struct fl_ext4_xset_arg) ==
               8 + 128 + FL_EXT4_PATH_MAX + FL_EXT4_XATTR_VALUE_MAX, "xset wire layout");
_Static_assert(sizeof(struct fl_ext4_open_arg) <= 4096 &&
               sizeof(struct fl_ext4_utimes_arg) <= 4096 &&
               sizeof(struct fl_ext4_rename_arg) <= 4096 &&
               sizeof(struct fl_ext4_symlink_arg) <= 4096 &&
               sizeof(struct fl_ext4_xget_arg) <= 4096 &&
               sizeof(struct fl_ext4_xset_arg) == 4096, "ext4 request fits volume max io");

static inline int fl_ext4_op_known(unsigned op) {
    return op >= FL_EXT4_FIRST_OP && op <= FL_EXT4_LAST_OP;
}

static inline int fl_ext4_bulk_op(unsigned op) {
    return op == FL_EXT4_BREAD || op == FL_EXT4_BWRITE || op == FL_EXT4_READ ||
           op == FL_EXT4_WRITE || op == FL_EXT4_READDIR;
}

static inline int fl_ext4_input(unsigned op) {
    switch (op) {
    case FL_EXT4_BWRITE: case FL_EXT4_STAT: case FL_EXT4_OPEN: case FL_EXT4_WRITE:
    case FL_EXT4_MKDIR: case FL_EXT4_UNLINK: case FL_EXT4_CHMOD: case FL_EXT4_CHOWN:
    case FL_EXT4_UTIMES: case FL_EXT4_RENAME: case FL_EXT4_SYMLINK:
    case FL_EXT4_XGET: case FL_EXT4_XLIST: case FL_EXT4_XSET: case FL_EXT4_XREMOVE:
    case FL_EXT4_READLINK:
        return 1;
    default:
        return 0;
    }
}

static inline int fl_ext4_var_reply(unsigned op) {
    return op == FL_EXT4_BREAD || op == FL_EXT4_READ || op == FL_EXT4_READDIR ||
           op == FL_EXT4_XGET || op == FL_EXT4_XLIST || op == FL_EXT4_READLINK;
}

// Fixed response payload bytes when result == 0 and !var_reply (0 otherwise).
static inline size_t fl_ext4_fixed_reply(unsigned op) {
    switch (op) {
    case FL_EXT4_INFO: return sizeof(struct fl_ext4_info);
    case FL_EXT4_STAT: return sizeof(struct fl_ext4_stat);
    case FL_EXT4_OPEN: return sizeof(uint64_t);
    case FL_EXT4_STATFS: return sizeof(struct guest_statfs);
    default: return 0;
    }
}

static inline int fl_ext4_valid_result(unsigned op, uint64_t len, long result) {
    if (result <= 0)
        return result >= -4095;
    if (!fl_ext4_var_reply(op) || (unsigned long)result > FL_EXT4_BULK_SIZE)
        return 0;
    return (op != FL_EXT4_BREAD && op != FL_EXT4_READ && op != FL_EXT4_READDIR) ||
           (unsigned long)result <= len;
}

// Capture before the native handler overwrites an in/out argument.
// A size-only xattr query returns the length, with no bytes on either wire.
static inline int fl_ext4_size_query(unsigned op, const void *arg) {
    if (op != FL_EXT4_XGET && op != FL_EXT4_XLIST)
        return 0;
    uint32_t limit;
    memcpy(&limit, arg, sizeof limit);
    return !limit;
}

static inline int fl_ext4_str_ok(const char *s, size_t cap) {
    return s && memchr(s, 0, cap) != NULL;
}

// Canonical relative path: "." for root, or non-empty '/'-separated components
// without leading/trailing slash, '.' or '..' components and embedded NUL.
static inline int fl_ext4_rel_valid(const char *rel) {
    if (!rel || !fl_ext4_str_ok(rel, FL_EXT4_PATH_MAX))
        return 0;
    size_t n = strlen(rel);
    if (!n || n >= FL_EXT4_PATH_MAX || rel[0] == '/' || rel[n - 1] == '/')
        return 0;
    if (!strcmp(rel, "."))
        return 1;
    size_t i = 0;
    while (i < n) {
        size_t start = i;
        while (i < n && rel[i] != '/')
            ++i;
        size_t len = i - start;
        if (!len || (len == 1 && rel[start] == '.') ||
            (len == 2 && rel[start] == '.' && rel[start + 1] == '.'))
            return 0;
        if (i < n)
            ++i;
    }
    return 1;
}

static inline long fl_ext4_rel_from_guest(const char *target, const char *path, char *out) {
    if (!target || !path || !out)
        return -EINVAL;
    size_t n = strlen(target);
    if (strncmp(path, target, n) || (path[n] && path[n] != '/'))
        return -ENOENT;
    const char *suffix = path + n;
    if (!*suffix) {
        strcpy(out, ".");
        return 0;
    }
    ++suffix;
    if (strlen(suffix) >= FL_EXT4_PATH_MAX)
        return -ENAMETOOLONG;
    strcpy(out, suffix);
    return fl_ext4_rel_valid(out) ? 0 : -EINVAL;
}

// Convert a native stat structure into the 128-byte arm64 Linux struct stat array.
static inline void fl_ext4_fill_linux_stat(const struct fl_ext4_stat *s, uint64_t st[16]) {
    memset(st, 0, 16 * sizeof *st);
    st[1] = s->ino;
    st[2] = (uint64_t)s->mode | ((uint64_t)s->nlink << 32);
    st[3] = (uint64_t)s->uid | ((uint64_t)s->gid << 32);
    st[4] = s->rdev;
    st[6] = s->size;
    st[7] = s->blksize ? s->blksize : 4096;
    st[8] = s->blocks;
    st[9] = s->atime_sec;
    st[10] = s->atime_nsec;
    st[11] = s->mtime_sec;
    st[12] = s->mtime_nsec;
    st[13] = s->ctime_sec;
    st[14] = s->ctime_nsec;
}

static inline int fl_ext4_valid(unsigned op, uint64_t id, uint64_t offset, uint64_t len) {
    if (!id || len > FL_EXT4_BULK_SIZE)
        return 0;
    if (id >= FL_EXT4_TICKET_BASE && (op == FL_EXT4_INFO || op == FL_EXT4_OPEN ||
        op == FL_EXT4_MKDIR || op == FL_EXT4_RENAME || op == FL_EXT4_SYMLINK))
        return 0;
    switch (op) {
    case FL_EXT4_INFO:
        return id == 1 && !offset && len == sizeof(struct fl_ext4_info);
    case FL_EXT4_BREAD:
        return id == 1 && offset <= INT64_MAX - len && len <= FL_EXT4_BULK_SIZE;
    case FL_EXT4_BWRITE:
        return id == 1 && offset <= INT64_MAX - len && len && len <= FL_EXT4_BULK_SIZE;
    case FL_EXT4_STAT:
        if (id >= FL_EXT4_TICKET_BASE)
            return !len && offset <= FL_EXT4_AT_SYMLINK_NOFOLLOW;
        return id == 1 && offset <= FL_EXT4_AT_SYMLINK_NOFOLLOW &&
               len == sizeof(struct fl_ext4_path_arg);
    case FL_EXT4_OPEN:
        return id == 1 && !offset && len == sizeof(struct fl_ext4_open_arg);
    case FL_EXT4_READ:
        return id >= FL_EXT4_TICKET_BASE && offset <= INT64_MAX - len && len <= FL_EXT4_BULK_SIZE;
    case FL_EXT4_WRITE:
        return id >= FL_EXT4_TICKET_BASE && offset <= INT64_MAX - len &&
               len <= FL_EXT4_BULK_SIZE;
    case FL_EXT4_CLOSE:
    case FL_EXT4_FSYNC:
        return id >= FL_EXT4_TICKET_BASE && !offset && !len;
    case FL_EXT4_FTRUNC:
        return id >= FL_EXT4_TICKET_BASE && offset <= INT64_MAX && !len;
    case FL_EXT4_READDIR:
        return id >= FL_EXT4_TICKET_BASE && offset <= INT64_MAX &&
               len >= 16 && len <= FL_EXT4_BULK_SIZE;
    case FL_EXT4_MKDIR:
        return id == 1 && offset <= 07777 && len == sizeof(struct fl_ext4_path_arg);
    case FL_EXT4_UNLINK:
        return id == 1 && offset <= FL_EXT4_AT_REMOVEDIR && len == sizeof(struct fl_ext4_path_arg);
    case FL_EXT4_CHMOD:
        return id == 1 && offset <= 07777 && len == sizeof(struct fl_ext4_path_arg);
    case FL_EXT4_CHOWN:
        return id == 1 && !offset && len == sizeof(struct fl_ext4_chown_arg);
    case FL_EXT4_UTIMES:
        return id == 1 && !offset && len == sizeof(struct fl_ext4_utimes_arg);
    case FL_EXT4_RENAME:
        return id == 1 && offset <= 7 && len == sizeof(struct fl_ext4_rename_arg);
    case FL_EXT4_SYMLINK:
        return id == 1 && !offset && len == sizeof(struct fl_ext4_symlink_arg);
    case FL_EXT4_STATFS:
        return id == 1 && !offset && len == sizeof(struct guest_statfs);
    case FL_EXT4_XGET:
    case FL_EXT4_XLIST:
        return (id == 1 || id >= FL_EXT4_TICKET_BASE) && !offset &&
               len == sizeof(struct fl_ext4_xget_arg);
    case FL_EXT4_XSET:
        return (id == 1 || id >= FL_EXT4_TICKET_BASE) && !offset &&
               len == sizeof(struct fl_ext4_xset_arg);
    case FL_EXT4_XREMOVE:
        return (id == 1 || id >= FL_EXT4_TICKET_BASE) && !offset &&
               len == sizeof(struct fl_ext4_xget_arg);
    case FL_EXT4_READLINK:
        return offset > 0 && offset <= FL_EXT4_PATH_MAX &&
               ((id == 1 && len == sizeof(struct fl_ext4_path_arg)) ||
                (id >= FL_EXT4_TICKET_BASE && !len));
    default:
        return 0;
    }
}
