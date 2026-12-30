// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>
#include <errno.h>
// VOL_AL00 7.0 include/hwbootfail/{core/boot_interface,
// chipsets/common/bootfail_{common,timer}}.h, common/single/bootfail_common.c.
// Times are monotonic milliseconds, only scalar fields cross into reports.
struct bbox_notify {
    uint32_t magic;
    int32_t proc_logs;
    uint32_t state;
    int32_t count;
    uint32_t timeout;
    int32_t error, description, stage;
    char temp[128], path[128];
};
struct bbox_action { uint32_t op; char name[64]; uint32_t timeout; };
struct bbox_failure {
    uint32_t magic;
    unsigned char reserved[12];
    int32_t error;
    unsigned char spare[8];
    int32_t stage;
    unsigned char private_data[928];
    int32_t description;
    unsigned char tail[60];
};
_Static_assert(sizeof(struct bbox_notify) == 288 && sizeof(struct bbox_action) == 72 &&
               sizeof(struct bbox_failure) == 1024, "ARM64 boot detector wire layout");
enum { BBOX_SUCCESS = 0x7fffffff, BBOX_TIMERS = 32, BBOX_SHORT = 600000, BBOX_LONG = 1800000 };
struct bbox_timer {
    uint64_t elapsed;
    uint32_t timeout, owner;
    unsigned paused;
    char name[64];
};
enum { BBOX_RING = 2048 }; // VOL_AL00 CONFIG_BBOX_BUFFER_SIZE
struct bbox_state {
    unsigned head, used, mem_requests;
    unsigned char ring[BBOX_RING];
    uint64_t start, last, elapsed;
    unsigned initialized, stage, shutdown, timeout, paused, expired;
    unsigned listener_pid, listener_generation, listener_tag, serial;
    unsigned reports, faults, exceptions, warnings, muted, written;
    unsigned log_intervals, timeout_sent;
    struct bbox_notify notify;
    struct bbox_timer timers[BBOX_TIMERS];
};
static inline void bbox_start(struct bbox_state *s, uint64_t now) {
    if (!s->initialized) {
        s->start = s->last = now;
        s->stage = 0x30000000; // KERNEL_STAGE_START
        s->timeout = BBOX_SHORT;
        s->notify.magic = 0x5a2c2c;
        s->notify.proc_logs = -1;
        s->initialized = 1;
    }
}
static inline int bbox_running(const struct bbox_state *s) {
    if (s->stage == BBOX_SUCCESS || s->paused || s->expired)
        return 0;
    for (unsigned i = 0; i < BBOX_TIMERS; ++i)
        if (s->timers[i].owner && !s->timers[i].paused)
            return 0;
    return 1;
}
static inline void bbox_step(struct bbox_state *s, uint64_t now) {
    bbox_start(s, now);
    if (now <= s->last)
        return;
    uint64_t dt = now - s->last;
    s->last = now;
    if (bbox_running(s))
        s->elapsed += dt;
    for (unsigned i = 0; i < BBOX_TIMERS; ++i)
        if (s->timers[i].owner && !s->timers[i].paused)
            s->timers[i].elapsed += dt;
}
static inline int bbox_action_ctl(struct bbox_state *s, struct bbox_action *cmd, unsigned pid,
                                  void (*trace)(const struct bbox_state *, unsigned, const char *)) {
    unsigned op = cmd->op - 0xbfac0000u;
    if (op > 5 || !pid || (op < 4 && !cmd->name[0]))
        return -EINVAL;
    cmd->name[63] = 0;
    struct bbox_timer *spare = NULL;
    for (unsigned i = 0; i < BBOX_TIMERS; ++i) {
        struct bbox_timer *a = &s->timers[i];
        if (!a->owner) {
            if (!spare)
                spare = a;
            continue;
        }
        if (op >= 4) {
            a->paused = op == 4;
            continue;
        }
        if (strcmp(a->name, cmd->name))
            continue;
        if (op == 1) {
            if (trace)
                trace(s, i, "stop");
            memset(a, 0, sizeof *a);
        } else if (op == 2 || op == 3)
            a->paused = op == 2;
        return 0;
    }
    // Huawei bootfail_timer.c action_timer_stop() re-evaluates the short
    // timer and succeeds even when expiry already unlinked the action.
    // bbox_running() derives that state from the remaining active timers.
    if (op == 1 || op >= 4)
        return 0;
    if (op)
        return -ENOENT;
    if (!spare)
        return -ENOSPC;
    spare->owner = pid;
    spare->timeout = cmd->timeout > BBOX_LONG ? BBOX_LONG : cmd->timeout;
    strcpy(spare->name, cmd->name);
    if (trace)
        trace(s, (unsigned)(spare - s->timers), "start");
    return 0;
}

// Board timing policy, outside the action ioctl ABI. Private volumes perform
// the entire package installation while these dependent init timers run.
// Do not relax other services, arbitrary deadlines, repeated late requests
// or the independent overall boot watchdog.
static inline uint32_t bbox_install_timeout(const struct bbox_action *a, unsigned pid,
                                             uint64_t age, uint32_t grace) {
    if (pid != 1 || a->op != 0xbfac0000u || a->timeout != 300000 || age >= 60000 ||
        !grace || grace > 180000) return a->timeout;
    static const char *const dependent[] = {
        "foundation wait bootevent.bms.main.bundles.ready",
        "accountmgr wait bootevent.account.ready",
        "foundation wait bootevent.wms.ready",
        "foundation wait bootevent.lockscreen.ready",
        "foundation wait bootevent.launcher.ready",
    };
    for (unsigned i = 0; i < sizeof dependent/sizeof *dependent; ++i)
        if (!strncmp(a->name,dependent[i],sizeof a->name)) return a->timeout + grace;
    return a->timeout;
}
