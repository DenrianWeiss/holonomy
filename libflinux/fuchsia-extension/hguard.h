// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <string.h>

// VOL_AL00 libkickdog.z.so writes on,30,init / kick,init / off,init /
// on,10,init. OH appspawn_kickdog.h supplies the Linux and named forms.
#define FL_VOLUME_HUNG 41u
enum { HG_TIMEOUT_GET = 1, HG_TIMEOUT_SET };
static inline int hg_volume_valid(uint64_t id, uint64_t off, uint64_t len) {
    return len == sizeof(uint32_t) && ((id == HG_TIMEOUT_GET && !off) ||
           (id == HG_TIMEOUT_SET && off <= UINT32_MAX));
}
enum { HG_HM = 1, HG_LINUX, HG_TIMEOUT, HG_COUNT };
enum { HG_META, HG_CHOWN, HG_CHMOD, HG_COMMAND };
enum { HG_INIT = 1, HG_APP, HG_WEB, HG_HYBRID, HG_FOUNDATION, HG_MEDIA };
static inline int hg_parse_timeout(const char *text, size_t n, uint32_t *value) {
    if (n && text[n - 1] == '\n')
        --n;
    if (!n)
        return -EINVAL;
    uint32_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned d = text[i] - '0';
        if (d > 9 || v > (UINT32_MAX - d) / 10)
            return -EINVAL;
        v = v * 10 + d;
    }
    *value = v;
    return 0;
}
struct hg_item {
    uint32_t node, action, value, gid;
    char command[40];
};
struct hg_meta { uint32_t mode, gid; };
struct hg_timer {
    uint32_t pid, role, node, timeout;
    uint64_t late;
    int64_t deadline;
    int reported;
};
static inline unsigned hg_role(unsigned pid, unsigned uid, const char *domain) {
    if (!pid || !domain)
        return 0;
    if (pid == 1 && !uid && (!*domain || !strcmp(domain, "u:r:init:s0")))
        return HG_INIT;
    if (uid == 5523 && !strcmp(domain, "u:r:foundation:s0"))
        return HG_FOUNDATION;
    if (uid == 1013 && !strcmp(domain, "u:r:media_service:s0"))
        return HG_MEDIA;
    if (!strcmp(domain, "u:r:appspawn:s0"))
        return HG_APP;
    if (!strcmp(domain, "u:r:nwebspawn:s0"))
        return HG_WEB;
    if (!strcmp(domain, "u:r:hybridspawn:s0"))
        return HG_HYBRID;
    return 0;
}
static inline int hg_expired(struct hg_timer *timer, int64_t now) {
    if (!timer->timeout || timer->reported || now < timer->deadline)
        return 0;
    timer->reported = 1;
    ++timer->late;
    return 1;
}
static inline int hg_apply(struct hg_timer *timer, unsigned pid, unsigned role,
                           unsigned node, const char *command, int64_t now) {
    if (!role || role > HG_MEDIA || !pid || !node || node >= HG_COUNT)
        return -EACCES;
    if (timer->timeout && (timer->pid != pid || timer->role != role || timer->node != node))
        return -EPERM;
    const char *names[] = {"", "init", "appspawn", "nwebspawn", "hybridspawn", "foundation", "media_service"};
    const char *comma = strrchr(command, ',');
    size_t n = strlen(command);
    if (node == HG_HM) {
        if (!comma || strcmp(comma + 1, names[role]))
            return -EINVAL;
        n = (size_t)(comma - command);
    } else if (role == HG_INIT)
        return -EACCES;
    unsigned seconds;
    if (node == HG_LINUX && (role == HG_FOUNDATION || role == HG_MEDIA) &&
        n == 5 && !memcmp(command, "on,72", 5))
        seconds = 72;
    else if (n == 5 && !memcmp(command, "on,30", 5))
        seconds = 30;
    else if (node == HG_HM && n == 5 && !memcmp(command, "on,10", 5))
        seconds = 10;
    else if (n == 4 && !memcmp(command, "kick", 4)) {
        if (!timer->timeout)
            return -ENOENT;
        seconds = timer->timeout;
    } else if (role == HG_INIT && n == 3 && !memcmp(command, "off", 3)) {
        if (!timer->timeout)
            return -ENOENT;
        timer->timeout = 0;
        timer->deadline = 0;
        return 0;
    } else
        return -EINVAL;
    int64_t interval = (int64_t)seconds * 1000000000;
    if (now < 0 || now > INT64_MAX - interval)
        return -ERANGE;
    timer->pid = pid;
    timer->role = role;
    timer->node = node;
    timer->timeout = seconds;
    timer->deadline = now + interval;
    timer->reported = 0;
    return 0;
}

// hiview.cfg changes both nodes to root:hiview, 0662. Never accept
// arbitrary guest ownership or make these proc/sysfs nodes executable.
static inline int hg_metadata(struct hg_meta *m, struct hg_item *op, int init) {
    if (op->action == HG_META) {
        op->value = m->mode;
        op->gid = m->gid;
        return 0;
    }
    if (!init)
        return -EPERM;
    if (op->action == HG_CHOWN && (!op->value || op->value == UINT32_MAX) &&
        (op->gid == 1201 || !op->gid || op->gid == UINT32_MAX)) {
        if (op->gid != UINT32_MAX)
            m->gid = op->gid;
        return 0;
    }
    if (op->action == HG_CHMOD && (op->value == 0662 || op->value == 0600)) {
        m->mode = op->value;
        return 0;
    }
    return -EPERM;
}
int hub_hguard(struct hg_item *op);
