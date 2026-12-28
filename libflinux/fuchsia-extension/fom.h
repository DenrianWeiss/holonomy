// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <string.h>

// VOL_AL00 data_monitor_service.cfg and /system/etc/passwd. The service
// submits a zero-padded struct fom_user_path via ioctl at 0x88d8.
#define FOM_ADD_PATH 0x40805301u
#define FOM_DOMAIN "u:r:data_monitor_service:s0"
#define FOM_EXE "/system/bin/data_monitor_service"
enum { FOM_UID = 7110, FOM_PATH_SIZE = 128, FOM_MAX_PATHS = 128 };
enum { FOM_NONE, FOM_DIRECTORY, FOM_MODE, FOM_PATH, FOM_LIMIT };
enum { FOM_STAT, FOM_CHOWN, FOM_READ_MODE, FOM_WRITE_MODE, FOM_ADD };
struct fom_op {
    uint32_t node, action, uid, gid, value;
    char path[FOM_PATH_SIZE];
};
struct fom_owner { uint32_t uid, gid; };
struct fom_state {
    struct fom_owner owner[FOM_LIMIT];
    uint32_t mode, count;
    char paths[FOM_MAX_PATHS][FOM_PATH_SIZE];
};
int hub_fom(struct fom_op *op);
static inline int fom_service(unsigned uid, unsigned gid, const char *domain) {
    return uid == FOM_UID && gid == FOM_UID && domain && !strcmp(domain, FOM_DOMAIN);
}
static inline int fom_path_ok(const char *path) {
    if (*path != '/' || !path[1] || !memchr(path, 0, FOM_PATH_SIZE))
        return 0;
    const char *part = path + 1;
    for (const char *p = part;; ++p) {
        if (*p && (unsigned char)*p < ' ')
            return 0;
        if (!*p || *p == '/') {
            if (p == part || (p - part == 1 && *part == '.') ||
                (p - part == 2 && part[0] == '.' && part[1] == '.'))
                return 0;
            if (!*p)
                return 1;
            part = p + 1;
        }
    }
}

// One policy per boot. The hub serializes updates, including concurrent
// service restarts. Keep duplicate additions idempotent and memory bounded.
static inline int fom_apply(struct fom_state *s, struct fom_op *op, unsigned uid, unsigned gid,
                            const char *domain) {
    if (!op->node || op->node >= FOM_LIMIT)
        return -EINVAL;
    struct fom_owner *owner = &s->owner[op->node];
    if (op->action == FOM_STAT) {
        op->uid = owner->uid;
        op->gid = owner->gid;
        return 0;
    }
    int init = !uid && domain && !strcmp(domain, "u:r:init:s0");
    if (op->action == FOM_CHOWN) {
        if (!init || (op->uid != UINT32_MAX && op->uid && op->uid != FOM_UID) ||
            (op->gid != UINT32_MAX && op->gid && op->gid != FOM_UID))
            return -EPERM;
        if (op->uid != UINT32_MAX)
            owner->uid = op->uid;
        if (op->gid != UINT32_MAX)
            owner->gid = op->gid;
        return 0;
    }
    if (!init && (!fom_service(uid, gid, domain) || owner->uid != uid ||
                  s->owner[FOM_DIRECTORY].uid != uid))
        return -EACCES;
    if (op->node == FOM_MODE && op->action == FOM_READ_MODE) {
        op->value = s->mode;
        return 0;
    }
    if (op->node == FOM_MODE && op->action == FOM_WRITE_MODE) {
        s->mode = op->value;
        return 0;
    }
    if (op->node != FOM_PATH || op->action != FOM_ADD)
        return -EINVAL;
    if (!fom_path_ok(op->path))
        return -EINVAL;
    for (unsigned i = 0; i < s->count; ++i)
        if (!strcmp(s->paths[i], op->path))
            return 0;
    if (s->count == FOM_MAX_PATHS)
        return -ENOSPC;
    strcpy(s->paths[s->count++], op->path);
    return 0;
}

static inline int fom_parse_mode(const char *p, size_t n, uint32_t *value) {
    if (n && p[n - 1] == '\n')
        --n;
    if (!n)
        return -EINVAL;
    uint32_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned d = p[i] - '0';
        if (d > 9 || v > (UINT32_MAX - d) / 10)
            return -EINVAL;
        v = 10 * v + d;
    }
    *value = v;
    return 0;
}
