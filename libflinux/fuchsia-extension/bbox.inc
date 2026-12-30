// SPDX-License-Identifier: GPL-2.0-only
// Shares the existing forked debug VMOs and their supervisor-only lock.
// Signal 0 of dp_notify belongs to trace_pipe. Signal 2 is the BBox listener.
static uint64_t bbox_now(void) { return (uint64_t)zx_clock_get_monotonic() / 1000000; }
static int bbox_node(const struct file *f) {
    return f && f->mode >> 12 == 2 && f->path && !strcmp(f->path, FL_BBOX_NODE);
}
static void bbox_event(struct bbox_state *s, unsigned state, int error, int detail) {
    s->notify.state = state;
    s->notify.stage = state == 3 ? s->stage : 0;
    s->notify.error = error;
    s->notify.description = detail;
    s->notify.count = state == 4 ? 0 : (int)s->log_intervals;
    s->notify.timeout = state == 4 ? 0 : 60000;
    if (dp_notify)
        zx_object_signal(dp_notify, 0, ZX_USER_SIGNAL_2);
}
static const char *bbox_timer_key(const char *name);
static int bbox_report_record(struct bbox_state *s, const char *kind, unsigned pid, unsigned tid,
                       unsigned type, unsigned ec, unsigned sig, unsigned code,
                       const char *module, uintptr_t offset, int fault, const struct bbox_timer *timer) {
    // Handled page faults cannot exhaust the fatal/boot-failure budget.
    unsigned seq = !fault ? ++s->reports :
                   !strcmp(kind, "exception") ? ++s->exceptions : ++s->faults;
    // Bound serial traffic and writes even under a persistent crash loop.
    if (seq > (fault ? 64u : 128u) && (seq & (seq - 1))) {
        ++s->muted;
        return 0;
    }
    char msg[320], name[40];
    // Never serialize a path, argument, machine address or user-supplied
    // detail text. Only allow simple basenames from executable mappings.
    if (!module || !*module || strlen(module) > 64 ||
        strspn(module, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(module)) {
        module = "unknown";
        offset = 0;
    }
    int n = snprintf(msg, sizeof msg,
        "FL_BBOX kind=%s seq=%u ms=%llu pid=%u tid=%u stage=%x type=%x ec=%x sig=%u code=%x module=%s off=%llx muted=%u%s%s\n",
        kind, seq, (unsigned long long)bbox_now(), pid, tid, s->stage, type, ec, sig, code,
        module, (unsigned long long)offset, s->muted,
        timer ? " action=" : "", timer ? (pid == 1 ? bbox_timer_key(timer->name) : "unknown") : "");
    if (n <= 0 || (size_t)n >= sizeof msg)
        return -EOVERFLOW;
    zx_debug_write(msg, (size_t)n);
    pstore_console_append(msg, (size_t)n);
    if (!fault)
        return 0;
    snprintf(name, sizeof name, "bbox-ramoops-%u", s->written++ % 8);
    return dp_pstore_put_record(name, msg, (size_t)n, 1);
}
static int bbox_report(struct bbox_state *s, const char *kind, unsigned pid, unsigned tid,
                       unsigned type, unsigned ec, unsigned sig, unsigned code,
                       const char *module, uintptr_t offset, int fault) {
    return bbox_report_record(s, kind, pid, tid, type, ec, sig, code, module, offset, fault, NULL);
}
void fl_bbox_exception(unsigned tid, unsigned type, unsigned ec, unsigned sig, unsigned code,
                       const char *module, uintptr_t offset) {
    if (!dp_state)
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    DP_GUARD();
    struct bbox_state *s = &dp_state->bbox;
    bbox_start(s, bbox_now());
    bbox_report(s, "exception", pid, tid, type, ec, sig, code, module, offset, 1);
}
void fl_bbox_exit(unsigned sig) {
    if (!dp_state || (sig != 4 && sig != 5 && sig != 6 && sig != 7 && sig != 8 && sig != 11 && sig != 31))
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    DP_GUARD();
    bbox_report(&dp_state->bbox, "fatal", pid, 0, 0, 0, sig, 0, NULL, 0, 1);
}
// Init sends boot actions via a userspace-controlled ioctl. Only log fixed
// bootevent names, never arbitrary guest text. Keep the pstore report ABI.
static const char *bbox_timer_key(const char *name) {
    // VOL_AL00 libinit_bootDetector.z.so ServiceStartActionTimer builds
    // "<service> wait bootevent.<event>". StartActionTimer copies at most
    // 63 bytes (concurrent_task_service truncates). Match wire pairs
    // exactly so an arbitrary prefix cannot be misidentified as init.
#define BBOX_BOOT_PAIR(service, event) { service " wait bootevent." event, event }
    static const struct { const char *wire, *event; } known[] = {
        BBOX_BOOT_PAIR("accountmgr", "account.ready"),
        BBOX_BOOT_PAIR("appspawn", "appspawn.started"),
        BBOX_BOOT_PAIR("av_session", "avsessionservice.ready"),
        BBOX_BOOT_PAIR("bootanimation", "bootanimation.started"),
        BBOX_BOOT_PAIR("bootanimation", "bootanimation.finished"),
        BBOX_BOOT_PAIR("concurrent_task_service", "concurrentTaskService.ready"),
        BBOX_BOOT_PAIR("foundation", "bms.main.bundles.ready"),
        BBOX_BOOT_PAIR("foundation", "appfwk.ready"),
        BBOX_BOOT_PAIR("foundation", "lockscreen.ready"),
        BBOX_BOOT_PAIR("foundation", "launcher.ready"),
        BBOX_BOOT_PAIR("foundation", "wms.ready"),
        BBOX_BOOT_PAIR("render_service", "renderservice.ready"),
        BBOX_BOOT_PAIR("hdf_devmgr", "hdf_devmgr.ready"),
        BBOX_BOOT_PAIR("huks_service", "huksService.ready"),
        BBOX_BOOT_PAIR("netmanager", "netmanager.ready"),
        BBOX_BOOT_PAIR("netmanager", "netsysnative.ready"),
        BBOX_BOOT_PAIR("param_watcher", "param_watcher.started"),
        BBOX_BOOT_PAIR("powermgr", "powermgr.ready"),
        BBOX_BOOT_PAIR("samgr", "samgr.ready"),
        BBOX_BOOT_PAIR("composer_host", "composer_host.ready"),
        { NULL, "init_main_user" }
    };
#undef BBOX_BOOT_PAIR
    const char *event = !strncmp(name, "bootevent.", 10) ? name + 10 : name;
    const size_t limit = sizeof ((struct bbox_action *)0)->name - 1;
    for (unsigned i = 0; i < sizeof known / sizeof known[0]; ++i) {
        if (!strcmp(event, known[i].event) ||
            (known[i].wire && !strncmp(name, known[i].wire, limit) && strlen(name) <= limit))
            return known[i].event;
    }
    return "unknown";
}
static void bbox_timer_log(const struct bbox_state *s, unsigned slot, const char *op) {
    const struct bbox_timer *a = &s->timers[slot];
    if (a->owner != 1)
        return;
    char msg[192];
    int n = snprintf(msg, sizeof msg,
        "FL_BBOX_TIMER ms=%llu pid=1 op=%s slot=%u name=%s timeout_ms=%u elapsed_ms=%llu\n",
        (unsigned long long)s->last, op, slot, bbox_timer_key(a->name),
        a->timeout, (unsigned long long)a->elapsed);
    if (n > 0 && (size_t)n < sizeof msg)
        zx_debug_write(msg, (size_t)n);
}
// Called with DP_GUARD for actual init transitions only. Duplicate starts
// and stopping already expired timers do not consume the logging budget.
static void bbox_timer_transition(const struct bbox_state *s, unsigned slot, const char *op) {
    static unsigned logged;
    if (logged < 64) {
        ++logged;
        bbox_timer_log(s, slot, op);
    }
}
// hwbootfail/core/boot_interface.h and process_{action,boot}_timer_timeout.
// The wire error is a boot detector enum, not a negated Linux errno.
static int bbox_timeout_error(unsigned stage, int action) {
    switch (stage >> 28) {
    case 3: return 0x30000006; // KERNEL_SYSTEM_FREEZE
    case 4: return action ? 0x40000004 : 0x4000000b;
    case 5: return action ? 0x50000004 : 0x50000008;
    default: return -ETIMEDOUT;
    }
}
static void bbox_check(struct bbox_state *s) {
    uint64_t now = bbox_now();
    bbox_step(s, now);
    // bootfail_log.c counts periodic saves, not the number of failed
    // actions. A pending fault takes precedence over routine log saves.
    if (s->stage != BBOX_SUCCESS && !s->timeout_sent && now >= s->start &&
        (now - s->start) / 60000 > s->log_intervals) {
        if (s->notify.state != 3)
            bbox_event(s, 2, 0, 0);
        s->log_intervals = (unsigned)((now - s->start) / 60000);
    }
    if (s->stage != BBOX_SUCCESS && !s->expired &&
        (s->elapsed >= s->timeout || now - s->start >= BBOX_LONG)) {
        s->expired = 1;
        bbox_report(s, "boot-timeout", 1, 0, 0, 0, 0, s->timeout, NULL, 0, 1);
        s->timeout_sent = 1;
        bbox_event(s, 3, bbox_timeout_error(s->stage, 0), 0);
    }
    for (unsigned i = 0; i < BBOX_TIMERS; ++i) {
        struct bbox_timer *a = &s->timers[i];
        if (!a->owner || a->paused || a->elapsed < a->timeout)
            continue;
        if (s->faults < 64)
            bbox_timer_log(s, i, "expire");
        // Several actions can expire in one tick. Retain the identity of
        // each one in pstore even though the listener signal coalesces.
        bbox_report_record(s, "action-timeout", a->owner, 0, 0, 0, 0, a->timeout, NULL, 0, 1, a);
        s->timeout_sent = 1;
        bbox_event(s, 3, bbox_timeout_error(s->stage, 1), 0);
        memset(a, 0, sizeof *a);
    }
}
void fl_bbox_tick(void) {
    if (!dp_state || fl_board_bbox_ioctl)
        return;
    DP_GUARD();
    bbox_check(&dp_state->bbox);
}
static int bbox_listener(int fd, struct bbox_state *s) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return s->listener_tag && s->listener_pid == pid &&
           s->listener_generation == fl_session_generation(pid) &&
           handles[description(fd)].kind == s->listener_tag;
}
static void bbox_close(int fd) {
    if (poll_alias(fd) >= 0)
        return;
    if (fl_board_bbox_ioctl) {
        if (fl_board_bbox_close)
            fl_board_bbox_close(description(fd));
        return;
    }
    if (!dp_state || !handles[description(fd)].kind)
        return;
    DP_GUARD();
    if (bbox_listener(fd, &dp_state->bbox))
        dp_state->bbox.listener_tag = 0;
}
static int bbox_poll(int fd, struct fl_poll_source *source) {
    if (fl_board_bbox_ioctl)
        return fl_board_bbox_poll ? fl_board_bbox_poll(description(fd), source) : -EOPNOTSUPP;
    if (!dp_state)
        return -ENODEV;
    DP_GUARD();
    source->handle = dp_notify;
    source->read = bbox_listener(fd, &dp_state->bbox) ? ZX_USER_SIGNAL_2 : ZX_USER_SIGNAL_3;
    return 0;
}
#include "bbox-hievent.inc"
#include "bbox-memcheck.inc"
static long bbox_ctl(int fd, unsigned cmd, uintptr_t arg) {
    if (fl_board_bbox_ioctl)
        return fl_board_bbox_ioctl(description(fd), cmd, arg);
    if (!dp_state)
        return -ENODEV;
    unsigned pid, uid, gid, val = 0;
    guest_ids(&pid, &uid, &gid);
    if (cmd == BBOX_CMD_INFO)
        return bbox_memcheck(arg, pid, uid);
    if (cmd >= 0xaf01 && cmd <= 0xaf08)
        return bbox_authorized(uid, guest_domain(), 0) ? -EOPNOTSUPP : -EPERM;
    // The image grants other users write access for fault reporting only.
    // Never grant a user control over boot state based on that mode bit.
    int admin = !uid || (uid == 1201 && !strcmp(guest_domain(), "u:r:hiview:s0"));
    if (!admin && cmd != 0x44004266 && cmd != 0x4048420b &&
        !(cmd == 0x4004426a && uid == 5528))
        return -EPERM;
    DP_GUARD();
    struct bbox_state *s = &dp_state->bbox;
    bbox_check(s);
    switch (cmd) {
    case 0x80044201: val = bbox_running(s); break;
    case 0x80044204: val = s->timeout; break;
    case 0x80044264: val = s->stage; break;
    case 0x80044269: val = s->shutdown; break;
    case 0x40044202: case 0x40044203:
        s->paused = cmd == 0x40044203;
        return 0;
    case 0x40044205: case 0x40044265: case 0x4004426a:
        if (__arch_copy_from_user(&val, (void *)arg, sizeof val))
            return -EFAULT;
        if (cmd == 0x40044205)
            s->timeout = val;
        else if (cmd == 0x4004426a) {
            if (val > 6)
                return -EINVAL;
            s->shutdown = val;
            bbox_report(s, "shutdown", pid, 0, cmd, 0, 0, val, NULL, 0, 0);
        } else if (val > s->stage && val <= BBOX_SUCCESS) {
            s->stage = val;
            bbox_report(s, "stage", pid, 0, cmd, 0, 0, val, NULL, 0, 0);
            if (val == BBOX_SUCCESS) {
                memset(s->timers, 0, sizeof s->timers);
                bbox_event(s, 4, 0, 0);
            }
        }
        return 0;
    case 0x4048420b: {
        if (!admin && (uid != 5523 || strcmp(guest_domain(), "u:r:foundation:s0")))
            return -EPERM;
        struct bbox_action a;
        if (__arch_copy_from_user(&a, (void *)arg, sizeof a))
            return -EFAULT;
        if (!admin && a.op >= 0xbfac0004u)
            return -EPERM;
        extern uint32_t fl_board_install_grace(void) __attribute__((weak));
        if (fl_board_install_grace && s->stage != BBOX_SUCCESS)
            a.timeout = bbox_install_timeout(&a,pid,s->last-s->start,fl_board_install_grace());
        return bbox_action_ctl(s, &a, pid, pid == 1 ? bbox_timer_transition : NULL);
    }
    case 0x44004266: {
        if (!admin && (uid != 5523 || strcmp(guest_domain(), "u:r:foundation:s0")))
            return -EPERM;
        struct bbox_failure b;
        if (__arch_copy_from_user(&b, (void *)arg, sizeof b))
            return -EFAULT;
        bbox_event(s, 3, b.error, b.description);
        if (b.stage > 0)
            s->notify.stage = b.stage;
        return bbox_report(s, "bootfail", pid, 0, cmd, 0, 0, b.error, NULL, 0, 1);
    }
    case 0x4004426f: {
        // Although _IOC_SIZE is four bytes the actual request is 288.
        struct bbox_notify req;
        if (__arch_copy_from_user(&req, (void *)arg, sizeof req) || req.magic != 0xa5e7e7)
            return -EFAULT;
        if (req.state > 6)
            return -EINVAL;
        if (req.state == 6) {
            if (req.proc_logs < 0 || req.proc_logs > 2)
                return -EPERM;
            s->notify.proc_logs = req.proc_logs;
            if (req.proc_logs != 2) {
                int rc = bbox_report(s, "save", pid, 0, cmd, 0, 0, s->notify.error, NULL, 0, 1);
                if (rc)
                    return rc;
            }
            if (req.proc_logs != 1) {
                s->notify.error = s->notify.description = s->notify.count = 0;
                s->notify.state = 0;
                zx_object_signal(dp_notify, ZX_USER_SIGNAL_2, 0);
            }
            return 0;
        }
        if (req.state == 1) {
            int sid, group;
            if (s->listener_tag && !bbox_listener(fd, s) &&
                s->listener_generation == fl_session_generation(s->listener_pid) &&
                !fl_session_query(s->listener_pid, &sid, &group))
                return -EBUSY;
            if (!bbox_listener(fd, s))
                memset(s->notify.path, 0, sizeof s->notify.path);
            memcpy(s->notify.temp, req.temp, sizeof req.temp);
            if (!++s->serial)
                ++s->serial;
            s->listener_pid = pid;
            s->listener_generation = fl_session_generation(pid);
            handles[description(fd)].kind = s->listener_tag = s->serial;
        }
        // Only the registered open description consumes poll events. The
        // separate BBOX_NOTIFY save/clean control above remains independent.
        if (!bbox_listener(fd, s))
            return -EPERM;
        if (req.state == 5)
            memcpy(s->notify.path, req.path, sizeof req.path);
        if (copyout(arg, &s->notify, sizeof s->notify) < 0)
            return -EFAULT;
        s->notify.state = 0;
        zx_object_signal(dp_notify, ZX_USER_SIGNAL_2, 0);
        return 0;
    }
    default:
        if (++s->warnings <= 8)
            bbox_report(s, "unsupported", pid, 0, cmd, 0, 0, ENOTTY, NULL, 0, 0);
        return -ENOTTY;
    }
    return copyout(arg, &val, sizeof val) < 0 ? -EFAULT : 0;
}
