// SPDX-License-Identifier: GPL-2.0-only
// ARM64 Linux POSIX timers, per-process IDs and one pending signal per timer.
// The gate protects this list, shared signal metadata and worker lifecycle.
struct guest_sigevent {
    uint64_t value;
    int signo, notify, thread;
    char reserved[44];
};
_Static_assert(sizeof(struct guest_sigevent) == 64, "ARM64 sigevent");
struct posix_guest_timer {
    struct posix_guest_timer *next;
    unsigned key, clock, creator, target, last;
    struct guest_sigevent event;
    int64_t due, interval;
};
static struct posix_guest_timer *posix_list;
static unsigned posix_next;
// Linux posix-timers.c retains a struct pid, not a numeric TID. Detach
// notifications permanently before another thread can occupy this slot.
// The timer ID stays valid until timer_delete or process teardown.
static void posix_timer_thread_exit(unsigned slot) {
    if (!slot)
        return;
    for (struct posix_guest_timer *t = posix_list; t; t = t->next) {
        if (t->target == slot)
            t->target = FL_THREAD_SLOTS; // zero would redirect it to the group
        if (t->clock == 3 && t->creator == slot) {
            t->creator = 0;
            t->due = t->interval = 0;
        }
    }
}
static struct posix_guest_timer **posix_find(unsigned key) {
    struct posix_guest_timer **p = &posix_list;
    while (*p && (*p)->key != key)
        p = &(*p)->next;
    return p;
}
static void posix_timer_dequeued(unsigned key, unsigned overrun) {
    struct posix_guest_timer *t = *posix_find(key);
    if (t)
        t->last = overrun;
}
static void posix_timer_reset(void) {
    while (posix_list) {
        struct posix_guest_timer *next = posix_list->next;
        free(posix_list);
        posix_list = next;
    }
    if (itimer_worker_live)
        itimer_wake();
}
static int64_t posix_now(const struct posix_guest_timer *t) {
    if (t->clock == 3)
        return t->creator ? itimer_runtime(t->creator) : -1;
    if (t->clock != 2)
        return zx_clock_get_monotonic();
    int64_t ns = retired_cpu;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        if (!signals[i].live)
            continue;
        int64_t runtime = itimer_runtime(i);
        if (runtime > 0)
            ns = itimer_add(ns, runtime);
    }
    return ns;
}
static void posix_notify(struct posix_guest_timer *t, uint64_t count) {
    unsigned slot = t->target, sig = t->event.signo, index = sig - 1;
    if (slot == FL_THREAD_SLOTS)
        return;
    uint64_t bit = 1UL << index;
    for (unsigned i = 0; i < value_count; ++i)
        if (values[i].timer == t->key) {
            uint64_t n = values[i].overrun + count;
            values[i].overrun = n > INT32_MAX ? INT32_MAX : n;
            return;
        }
    struct signal_state *s = &signals[slot];
    if (slot && !s->live)
        return;
    unsigned pending = slot ? s->count[index] : (shared_signals.pending & bit) ?
                       1 + shared_signals.extra[index] : 0;
    if ((pending && sig < 32) || pending >= 65535)
        return;
    int waiter = 0, target = 0;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        if (!signals[i].live || (slot && i != slot))
            continue;
        if (signals[i].waiting & bit)
            waiter = i;
        if (!(signals[i].mask & bit) && (!target || signals[i].interruptible))
            target = i;
    }
    if (target && !waiter && dispositions[index].handler <= 1) {
        if (dispositions[index].handler || sig == 17 || sig == 23 || sig == 28)
            return;
        if ((sig < 18 || sig > 22) && pid > 1)
            terminate_guest_locked(sig);
    }
    if (queue_value(slot, index, pending, t->event.value))
        return;
    values[value_count - 1].timer = t->key;
    values[value_count - 1].overrun = count > INT32_MAX ? INT32_MAX : count - 1;
    if (slot) {
        ++s->count[index];
        s->queued |= bit;
    } else if (pending)
        ++shared_signals.extra[index];
    else
        shared_signals.pending |= bit;
    fl_signalfd_refresh();
    int wake = waiter ? waiter : target;
    if (wake) {
        atomic_fetch_add(&signals[wake].sequence, 1);
        zx_futex_wake(&signals[wake].sequence, 1);
        if (atomic_load(&restricted[wake].epoch) & 1)
            itimer_kick(wake);
    }
}
static int posix_timer_run(int64_t *deadline) {
    int active = 0;
    for (struct posix_guest_timer *t = posix_list; t; t = t->next) {
        if (!t->due || t->event.notify == 1)
            continue;
        int64_t now = posix_now(t);
        if (now < 0) {
            t->due = 0;
            continue;
        }
        if (now >= t->due) {
            uint64_t n = 1 + (t->interval ? (now - t->due) / t->interval : 0);
            t->due = t->interval ? itimer_forward(t->due, now, t->interval) : 0;
            posix_notify(t, n);
        }
        if (t->due) {
            int64_t next = (t->clock == 2 || t->clock == 3) ? zx_deadline_after(itimer_tick) : t->due;
            if (next < *deadline)
                *deadline = next;
            active = 1;
        }
    }
    return active;
}
static int posix_create(int tid, uint64_t *x) {
    int clock = x[0];
    if (clock == 8 || clock == 9 || clock == FL_CLOCK_POWEROFF_ALARM) {
        if (!(cred.effective & (1ULL << 35)))
            return -1;
        if (!fl_rtc_alarm_available(clock))
            return -95;
        clock = clock == 9 ? 7 : 0;
    }
    if (clock != 0 && clock != 1 && clock != 2 && clock != 3 && clock != 7)
        return clock >= 4 && clock <= 6 ? -95 : -22;
    struct guest_sigevent ev = {.signo = 14};
    if (x[1] && (x[1] < 4096 || __arch_copy_from_user(&ev, (void *)x[1], sizeof ev)))
        return -14;
    unsigned slot = 0;
    if (ev.notify == 4) {
        slot = fl_thread_slot(ev.thread, pid);
        if (!slot || !signals[slot].live)
            return -22;
    } else if ((unsigned)ev.notify > 2)
        return -22;
    if (ev.notify != 1 && (ev.signo <= 0 || ev.signo > 64))
        return -22;
    struct posix_guest_timer *t = calloc(1, sizeof *t);
    if (!t)
        return -11;
    unsigned id;
    do {
        id = posix_next++ & INT32_MAX;
    } while (*posix_find(id + 1));
    if (x[2] < 4096 || __arch_copy_to_user((void *)x[2], &id, sizeof id)) {
        free(t);
        return -14;
    }
    if (!x[1])
        ev.value = id;
    *t = (struct posix_guest_timer){.next = posix_list, .key = id + 1, .clock = clock,
        .creator = fl_thread_slot(tid, pid), .target = slot, .event = ev};
    posix_list = t;
    return 0;
}
static int64_t posix_ns(struct fl_timespec ts) {
    if (ts.sec < 0 || (uint64_t)ts.nsec >= 1000000000)
        return -1;
    return ts.sec > INT64_MAX / 1000000000 ? INT64_MAX :
           itimer_add(ts.sec * 1000000000, ts.nsec);
}
static struct fl_timespec posix_ts(int64_t ns) {
    return (struct fl_timespec){ns / 1000000000, ns % 1000000000};
}
static long posix_call_locked(int tid, long nr, uint64_t *x) {
    if (nr == FL_timer_create)
        return posix_create(tid, x);
    struct posix_guest_timer **link = posix_find((unsigned)x[0] + 1);
    struct posix_guest_timer *t = *link;
    if (!t)
        return -22;
    if (nr == FL_timer_delete) {
        *link = t->next;
        free(t);
        if (itimer_worker_live)
            itimer_wake();
        return 0;
    }
    if (nr == FL_timer_getoverrun)
        return t->last;
    int64_t now = posix_now(t);
    // posix_cpu_timer_get leaves the result zeroed when its task
    // is gone, while posix_cpu_timer_set returns ESRCH.
    if (now < 0 && nr != FL_timer_gettime)
        return -3;
    if (t->due && t->due <= now && t->event.notify == 1)
        t->due = t->interval ? itimer_forward(t->due, now, t->interval) : 0;
    int64_t left = t->due ? (t->due <= now ? (t->event.notify == 1 ? 0 : 1) : t->due - now) : 0;
    struct fl_timespec old[2] = {posix_ts(t->interval), posix_ts(left)};
    uintptr_t out = x[1];
    if (nr == FL_timer_settime) {
        struct fl_timespec input[2];
        if (x[2] < 4096 || __arch_copy_from_user(input, (void *)x[2], sizeof input))
            return -14;
        int64_t delta = posix_ns(input[1]), step = posix_ns(input[0]);
        if (delta < 0 || step < 0)
            return -22;
        if (delta && !(x[1] & 1))
            delta = itimer_add(now, delta);
        else if (delta && !t->clock) {
            int64_t real, mono;
            int rc = fl_realtime_sample(&real, &mono);
            if (rc)
                return rc;
            delta = delta <= real ? mono : itimer_add(mono, delta - real);
        }
        if (delta && t->event.notify != 1 && itimer_start())
            return -11;
        t->due = delta;
        t->interval = delta ? step : 0;
        t->last = 0;
        if (itimer_worker_live)
            itimer_wake();
        out = x[3];
        if (!out)
            return 0;
    }
    return out < 4096 || __arch_copy_to_user((void *)out, old, sizeof old) ? -14 : 0;
}
static long guest_posix_timer(int tid, long nr, uint64_t *x) {
    GATE_LOCK();
    long rc = posix_call_locked(tid, nr, x);
    GATE_UNLOCK();
    return rc;
}
