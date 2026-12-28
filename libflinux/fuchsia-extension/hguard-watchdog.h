// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <errno.h>
#include <string.h>

// Huawei linux-6.6-lts/include/uapi/linux/watchdog.h on arm64. The
// software timer has WDIOF_ALARMONLY and no control over a board or host.
#define HG_WD_SUPPORT 0x80285700u
#define HG_WD_STATUS 0x80045701u
#define HG_WD_BOOT_STATUS 0x80045702u
#define HG_WD_OPTIONS 0x80045704u
#define HG_WD_KEEPALIVE 0x80045705u
#define HG_WD_SET_TIMEOUT 0xc0045706u
#define HG_WD_GET_TIMEOUT 0x80045707u
#define HG_WD_SET_PRE 0xc0045708u
#define HG_WD_GET_PRE 0x80045709u
#define HG_WD_LEFT 0x8004570au
#define HG_WD_DOMAIN "u:r:watchdog_service:s0"
#define HG_WD_EXE "/system/bin/watchdog_service"
enum { HG_WD_OPEN = 1, HG_WD_CLOSE, HG_WD_WRITE, HG_WD_UID = 1100 };
struct hg_wd_info { uint32_t options, firmware; char name[32]; };
_Static_assert(sizeof(struct hg_wd_info) == 40, "arm64 watchdog_info");
struct hg_wd {
    unsigned owner, timeout, pre, active, warned, magic, pinged;
    int64_t deadline;
};
static inline int hg_watchdog_subject(unsigned uid, unsigned gid, const char *domain) {
    return uid == HG_WD_UID && gid == HG_WD_UID && domain && !strcmp(domain, HG_WD_DOMAIN);
}
static inline int hg_wd_event(struct hg_wd *wd, int64_t now) {
    if (!wd->active)
        return 0;
    if (now >= wd->deadline) {
        wd->active = 0;
        return 2;
    }
    if (wd->pre && !wd->warned && now >= wd->deadline - (int64_t)wd->pre * 1000000000) {
        wd->warned = 1;
        return 1;
    }
    return 0;
}
static inline int64_t hg_wd_next(const struct hg_wd *wd) {
    if (!wd->active)
        return INT64_MAX;
    return wd->deadline - (wd->warned ? 0 : (int64_t)wd->pre * 1000000000);
}
static inline int hg_wd_feed(struct hg_wd *wd, int64_t now) {
    int64_t span = (int64_t)wd->timeout * 1000000000;
    if (now < 0 || now > INT64_MAX - span)
        return -ERANGE;
    wd->active = wd->pinged = 1;
    wd->warned = 0;
    wd->deadline = now + span;
    return 0;
}
static inline int hg_wd_action(struct hg_wd *wd, unsigned owner, unsigned op,
                               unsigned *value, int64_t now) {
    if (!owner)
        return -EACCES;
    if (op == HG_WD_OPEN) {
        if (wd->owner)
            return -EBUSY;
        if (!wd->timeout)
            wd->timeout = 60;
        int rc = hg_wd_feed(wd, now);
        if (!rc) {
            wd->owner = owner;
            wd->magic = 0;
        }
        return rc;
    }
    if (wd->owner != owner)
        return -EBADF;
    switch (op) {
    case HG_WD_CLOSE:
        wd->owner = 0;
        if (wd->magic)
            wd->active = 0;
        wd->magic = 0;
        return wd->active ? hg_wd_feed(wd, now) : 0;
    case HG_WD_WRITE:
        wd->magic = !!*value;
        return wd->active ? hg_wd_feed(wd, now) : -EPIPE;
    case HG_WD_STATUS:
        *value = (wd->magic ? 0x100u : 0u) | (wd->pinged ? 0x8000u : 0u);
        wd->pinged = 0;
        return 0;
    case HG_WD_BOOT_STATUS:
        *value = 0;
        return 0;
    case HG_WD_OPTIONS:
        if (!*value || (*value & ~3u))
            return -EINVAL;
        if (*value & 1)
            wd->active = 0;
        return (*value & 2) ? hg_wd_feed(wd, now) : 0;
    case HG_WD_KEEPALIVE:
        return wd->active ? hg_wd_feed(wd, now) : -EPIPE;
    case HG_WD_SET_TIMEOUT:
        if (!*value || *value > 65535)
            return -EINVAL;
        wd->timeout = *value;
        if (wd->pre >= wd->timeout)
            wd->pre = 0;
        return wd->active ? hg_wd_feed(wd, now) : 0;
    case HG_WD_GET_TIMEOUT:
        *value = wd->timeout;
        return 0;
    case HG_WD_SET_PRE:
        if (*value >= wd->timeout)
            return -EINVAL;
        wd->pre = *value;
        return 0;
    case HG_WD_GET_PRE:
        *value = wd->pre;
        return 0;
    case HG_WD_LEFT:
        *value = wd->active && wd->deadline > now ?
                 (unsigned)((wd->deadline - now + 999999999) / 1000000000) : 0;
        return 0;
    default:
        return -ENOTTY;
    }
}
int hub_hg_watchdog(unsigned command, unsigned *value);
