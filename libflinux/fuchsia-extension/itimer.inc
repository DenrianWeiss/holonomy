// SPDX-License-Identifier: GPL-2.0-only
// ARM64 __kernel_old_itimerval. Linux 6.6 kernel/time/{itimer,posix-cpu-timers}.c.
// These are process timers, retained over exec and absent in a new fork runner.
struct guest_timeval { int64_t sec, usec; };
struct guest_itimerval { struct guest_timeval interval, value; };
_Static_assert(sizeof(struct guest_itimerval) == 32, "arm64 itimerval");
enum { itimer_tick = 10000000 }; // both Kbuild configurations have CONFIG_HZ=100
static struct guest_itimer_state {
    int64_t due, interval, deferred;
} itimers[3];
static zx_futex_t itimer_sequence;
static int itimer_worker_live;

static int64_t itimer_add(int64_t a, int64_t b) {
    return INT64_MAX - a < b ? INT64_MAX : a + b;
}
static int64_t itimer_ns(struct guest_timeval v) {
    if (v.sec < 0 || (uint64_t)v.usec >= 1000000)
        return -1;
    if (v.sec > INT64_MAX / 1000000000)
        return INT64_MAX;
    return itimer_add(v.sec * 1000000000, v.usec * 1000);
}
static struct guest_timeval itimer_tv(int64_t ns) {
    return (struct guest_timeval){ns / 1000000000, ns % 1000000000 / 1000};
}

// Only count actual scheduled time on guest threads. ITIMER_PROF includes
// syscall dispatch. ITIMER_VIRTUAL charges restricted execution boundaries,
// including a thread still executing when another thread samples the group.
// Guest gate serializes counters. Never hold it while in restricted mode.
static struct itimer_cpu_sample {
    int64_t last[2];
    int user;
} itimer_cpu[FL_THREAD_SLOTS];
static int64_t itimer_elapsed[2];
static int64_t itimer_runtime(unsigned slot) {
    zx_handle_t thread = atomic_load(&restricted[slot].thread);
    zx_info_thread_stats_t stats;
    if (!thread || zx_object_get_info(thread, ZX_INFO_THREAD_STATS, &stats,
                                       sizeof stats, NULL, NULL))
        return -1;
    return stats.total_runtime;
}
static void itimer_charge(unsigned slot, unsigned clock, int64_t now) {
    struct itimer_cpu_sample *c = &itimer_cpu[slot];
    if (now < 0)
        return;
    if ((clock || c->user) && now > c->last[clock])
        itimer_elapsed[clock] = itimer_add(itimer_elapsed[clock], now - c->last[clock]);
    c->last[clock] = now;
}
static void itimer_boundary(struct restricted_epoch *e, int entering) {
    unsigned slot = e - restricted;
    GATE_LOCK();
    if (itimers[1].due) {
        itimer_charge(slot, 0, itimer_runtime(slot));
        itimer_cpu[slot].user = entering;
    }
    GATE_UNLOCK();
}
static int64_t retired_cpu;
static void itimer_thread_exit(unsigned slot) {
    int64_t now = itimer_runtime(slot);
    if (now > 0)
        retired_cpu = itimer_add(retired_cpu, now);
    if (itimers[1].due || itimers[2].due) {
        for (unsigned i = 0; i < 2; ++i)
            if (itimers[i + 1].due)
                itimer_charge(slot, i, now);
    }
    itimer_cpu[slot] = (struct itimer_cpu_sample){0};
    atomic_store(&restricted[slot].thread, 0);
}
static int64_t itimer_now(unsigned which, int reset) {
    if (!which)
        return zx_clock_get_monotonic();
    unsigned clock = which - 1;
    if (reset)
        itimer_elapsed[clock] = 0;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        if (!signals[i].live)
            continue;
        if (reset) {
            int64_t now = itimer_runtime(i);
            itimer_cpu[i].last[clock] = now < 0 ? 0 : now;
            if (!clock)
                itimer_cpu[i].user = atomic_load(&restricted[i].in_guest);
        } else if (clock || itimer_cpu[i].user)
            itimer_charge(i, clock, itimer_runtime(i));
    }
    return itimer_elapsed[clock];
}

static void itimer_wake(void) {
    atomic_fetch_add(&itimer_sequence, 1);
    zx_futex_wake(&itimer_sequence, 1);
}
static int64_t itimer_forward(int64_t due, int64_t now, int64_t interval) {
    return itimer_add(now, interval - (now - due) % interval);
}
// Linux restarts a periodic real timer only when SIGALRM is dequeued.
static void itimer_consumed(void) {
    struct guest_itimer_state *t = &itimers[0];
    if (t->deferred) {
        t->due = itimer_forward(t->deferred, zx_clock_get_monotonic(), t->interval);
        t->deferred = 0;
        itimer_wake();
    }
}
static void itimer_expire(unsigned which, int64_t now) {
    const unsigned signo[] = {14, 26, 27};
    unsigned sig = signo[which], fatal = 0;
    uint64_t bit = 1UL << (sig - 1);
    struct guest_itimer_state *t = &itimers[which];
    int64_t due = t->due;
    t->due = which && t->interval ? itimer_forward(due, now, t->interval) : 0;
    if (which == 1 && !t->due)
        atomic_store(&virtual_itimer_running, 0);
    if (!(shared_signals.pending & bit)) {
        struct process_signal msg = {.op = FL_SIGNAL_PID, .target = pid, .sig = sig, .may_kill = 1};
        receive_signal(&msg, &fatal, "itimer");
        if (fatal)
            terminate_guest_locked(fatal);
        if (!(shared_signals.pending & bit))
            return;
        // SI_KERNEL is internal only. Do not accept it on signal channels.
        shared_signals.code[sig - 1] = 128;
        shared_signals.uid[sig - 1] = 0;
        for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i)
            if (signals[i].live && !(signals[i].mask & bit) &&
                (atomic_load(&restricted[i].epoch) & 1) &&
                !itimer_kick(i))
                break;
    }
    if (!which && t->interval)
        t->deferred = due;
}
static int itimer_worker(void *unused);
static int itimer_start(void) {
    if (itimer_worker_live)
        return 0;
    thrd_t worker;
    if (thrd_create(&worker, itimer_worker, NULL) != thrd_success)
        return -11;
    thrd_detach(worker);
    itimer_worker_live = 1;
    return 0;
}
#include "posix-timer.inc"
static int itimer_worker(void *unused) {
    (void)unused;
    for (;;) {
        GATE_LOCK();
        for (unsigned i = 0; i < 3; ++i) {
            if (!itimers[i].due)
                continue;
            int64_t now = itimer_now(i, 0);
            if (now >= itimers[i].due)
                itimer_expire(i, now);
        }
        int64_t deadline = itimers[0].due ? itimers[0].due : ZX_TIME_INFINITE;
        int active = posix_timer_run(&deadline);
        if (itimers[1].due || itimers[2].due) {
            int64_t tick = zx_deadline_after(itimer_tick);
            if (tick < deadline)
                deadline = tick;
        } else if (!active && !itimers[0].due && !itimers[0].deferred) {
            itimer_worker_live = 0;
            GATE_UNLOCK();
            return 0;
        }
        int seq = atomic_load(&itimer_sequence);
        GATE_UNLOCK();
        zx_futex_wait(&itimer_sequence, seq, ZX_HANDLE_INVALID, deadline);
    }
}
static long guest_itimer(long nr, uint64_t *x) {
    unsigned which = (unsigned)x[0];
    int set = nr == FL_setitimer;
    struct guest_itimerval next = {0}, old;
    if (set && x[1] && (x[1] < 4096 || __arch_copy_from_user(&next, (void *)x[1], sizeof next)))
        return -14;
    int64_t value = itimer_ns(next.value), interval = itimer_ns(next.interval);
    if (which > 2 || value < 0 || interval < 0)
        return -22;
    GATE_LOCK();
    struct guest_itimer_state *t = &itimers[which];
    int64_t left = t->due ? t->due - itimer_now(which, 0) : 0;
    if (t->due && left <= 0)
        left = which ? itimer_tick : 1000;
    old = (struct guest_itimerval){itimer_tv(t->interval), itimer_tv(left)};
    if (set) {
        if (value && itimer_start()) {
            GATE_UNLOCK();
            return -11;
        }
        if (which == 1)
            atomic_store(&virtual_itimer_running, !!value);
        t->deferred = 0;
        t->interval = which || value ? interval : 0;
        t->due = value ? itimer_add(itimer_now(which, 1),
                                     which ? itimer_add(value, itimer_tick) : value) : 0;
        if (itimer_worker_live)
            itimer_wake();
    }
    GATE_UNLOCK();
    uintptr_t out = x[set ? 2 : 1];
    return (!set || out) && (out < 4096 || __arch_copy_to_user((void *)out, &old, sizeof old)) ? -14 : 0;
}

static long clock_sleep_until(int tid, uintptr_t request, uintptr_t remaining, int absolute, int realtime) {
    struct fl_timespec ts;
    if (request < 4096 || __arch_copy_from_user(&ts, (void *)request, sizeof ts))
        return -14;
    if (ts.sec < 0 || (uint64_t)ts.nsec >= 1000000000)
        return -22;
    int64_t ns = ts.sec > INT64_MAX / 1000000000 ? INT64_MAX :
                 itimer_add(ts.sec * 1000000000, ts.nsec);
    int64_t deadline = absolute ? ns : itimer_add(zx_clock_get_monotonic(), ns);
    if (absolute && realtime) {
        int64_t real, mono;
        int rc = fl_realtime_sample(&real, &mono);
        if (rc)
            return rc;
        deadline = ns <= real ? mono : itimer_add(mono, ns - real);
    }
    struct signal_state *s = &signals[fl_thread_slot(tid, pid)];
    int wait_err = 0;
    GATE_LOCK();
    s->interruptible = 1;
    while (zx_clock_get_monotonic() < deadline && !caught_signal(s)) {
        int seq = atomic_load(&s->sequence);
        guest_wait_unlock();
        int status = zx_futex_wait(&s->sequence, seq, ZX_HANDLE_INVALID, deadline);
        guest_wait_lock();
        if (status && status != ZX_ERR_BAD_STATE && status != ZX_ERR_TIMED_OUT) {
            wait_err = 1;
            break;
        }
    }
    s->interruptible = 0;
    GATE_UNLOCK();
    if (wait_err)
        return -5;
    int64_t rem = deadline - zx_clock_get_monotonic();
    if (rem <= 0)
        return 0;
    ts = (struct fl_timespec){rem / 1000000000, rem % 1000000000};
    return !absolute && remaining && (remaining < 4096 || __arch_copy_to_user((void *)remaining, &ts, sizeof ts)) ? -14 : -4;
}

static long guest_nanosleep(int tid, uint64_t *x) {
    return clock_sleep_until(tid, x[0], x[1], 0, 0);
}

static long guest_clock(int tid, long nr, uint64_t *x) {
    int64_t ns = 0, mono;
    int clock = (int)x[0];
    if (nr == FL_settimeofday || nr == FL_clock_settime) {
        int zone[2];
        int64_t real;
        const int *tz = NULL;
        const int64_t *requested = NULL;
        if (nr == FL_settimeofday) {
            if (x[0]) {
                struct guest_timeval tv;
                if (x[0] < 4096 || __arch_copy_from_user(&tv, (void *)x[0], sizeof tv))
                    return -14;
                real = itimer_ns(tv);
                requested = &real;
            }
            if (x[1]) {
                if (x[1] < 4096 || __arch_copy_from_user(zone, (void *)x[1], sizeof zone))
                    return -14;
                tz = zone;
            }
        } else {
            struct fl_timespec ts;
            if (clock != 0)
                return -22;
            if (x[1] < 4096 || __arch_copy_from_user(&ts, (void *)x[1], sizeof ts))
                return -14;
            real = posix_ns(ts);
            requested = &real;
        }
        if (requested && (real < 0 || real == INT64_MAX))
            return -22;
        if (!(cred.effective & (1ULL << 25))) // CAP_SYS_TIME
            return -1;
        return fl_realtime_update(requested, tz);
    }
    if (nr == FL_gettimeofday) {
        if (x[0]) {
            int rc = fl_realtime_sample(&ns, &mono);
            if (rc)
                return rc;
            struct guest_timeval tv = itimer_tv(ns);
            if (x[0] < 4096 || __arch_copy_to_user((void *)x[0], &tv, sizeof tv))
                return -14;
        }
        int utc[2];
        fl_realtime_zone(utc);
        return x[1] && (x[1] < 4096 || __arch_copy_to_user((void *)x[1], utc, sizeof utc)) ? -14 : 0;
    }
    if (clock < 0 || (clock > 9 && clock != FL_CLOCK_POWEROFF_ALARM))
        return -22;
    if (clock == FL_CLOCK_POWEROFF_ALARM && !fl_rtc_alarm_available(clock))
        return -95;
    if (nr == FL_clock_nanosleep) {
        if (clock == 8 || clock == 9 || clock == FL_CLOCK_POWEROFF_ALARM) {
            if (!(cred.effective & (1ULL << 35)))
                return -1;
            if (!fl_rtc_alarm_available(clock))
                return -95;
            clock = clock == 9 ? 7 : 0;
        }
        if (clock == 3)
            return -22;
        if (clock != 0 && clock != 1 && clock != 7)
            return -95;
        return clock_sleep_until(tid, x[2], x[3], x[1] & 1, clock == 0);
    }
    int coarse = clock == 5 || clock == 6;
    if (nr == FL_clock_getres) {
        if (!x[1])
            return 0;
        ns = coarse ? itimer_tick : 1;
    } else if (clock == 0 || clock == 5 || clock == 8 || clock == FL_CLOCK_POWEROFF_ALARM) {
        int rc = fl_realtime_sample(&ns, &mono);
        if (rc)
            return rc;
    } else if (clock == 2) {
        GATE_LOCK();
        ns = retired_cpu;
        for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
            if (!signals[i].live)
                continue;
            int64_t runtime = itimer_runtime(i);
            if (runtime > 0)
                ns = itimer_add(ns, runtime);
        }
        GATE_UNLOCK();
    } else if (clock == 3) {
        ns = itimer_runtime(fl_thread_slot(tid, pid));
        if (ns < 0)
            return -5;
    } else if (fl_monotonic_ns(&ns))
        return -5;
    if (coarse)
        ns -= ns % itimer_tick;
    struct fl_timespec ts = {ns / 1000000000, ns % 1000000000};
    return x[1] < 4096 || __arch_copy_to_user((void *)x[1], &ts, sizeof ts) ? -14 : 0;
}

// Called with the guest gate held by the timerfd descriptor path.
int guest_timerfd_interrupted(void) {
    return caught_signal(&signals[fl_thread_slot(fl_signal_reader(), pid)]);
}
int guest_timerfd_alarm_capable(void) {
    // Linux capability.h CAP_WAKE_ALARM is 35 (27 is CAP_MKNOD).
    return !!(cred.effective & GUEST_CAP_WAKE_ALARM_MASK);
}
