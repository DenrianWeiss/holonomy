// SPDX-License-Identifier: GPL-2.0-only
// The leader of a duplicated descriptor owns the schedule and tick counter.
// Every alias holds its own handle to the same kernel timer for poll/epoll.
// A forked description additionally shares one VMO; copying its scalar fields
// would let parent and child consume the same expirations independently.
#include <liblinux/rtc.h>
extern int guest_timerfd_interrupted(void);
extern int guest_timerfd_alarm_capable(void);

// Legacy host tests intentionally provide only the original scalar handle
// fields. Production and the fork regression use the shared representation.
#if defined(__Fuchsia__) || defined(FL_TIMERFD_SHARED_TEST)
#define FL_TIMERFD_SHARED_STATE 1
#define TIMERFD_SHARED_MAGIC 0x54464434u // "TFD4"
struct timerfd_shared {
    struct event_state event;
    uint32_t magic, version, clock, reserved;
    _Atomic int64_t next, period, rtc_flags, rtc_offset;
    _Atomic uint64_t ticks;
    _Atomic unsigned lock;
};
static struct timerfd_shared *timerfd_shared(unsigned fd) {
    return (struct timerfd_shared *)handles[description(fd)].event_state;
}
static int timerfd_lock_shared(unsigned fd) {
    struct timerfd_shared *s = timerfd_shared(fd);
    if (!s)
        return 0;
    unsigned expected;
    do {
        expected = 0;
    } while (!atomic_compare_exchange_weak_explicit(&s->lock, &expected, 1,
                                                    memory_order_acquire, memory_order_relaxed));
    return 1;
}
static void timerfd_unlock_shared(unsigned fd) {
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        atomic_store_explicit(&s->lock, 0, memory_order_release);
}
#else
static int timerfd_lock_shared(unsigned fd) { (void)fd; return 0; }
static void timerfd_unlock_shared(unsigned fd) { (void)fd; }
#endif

struct timerfd_lock_guard { unsigned fd; int held; };
static void timerfd_lock_guard_drop(struct timerfd_lock_guard *g) {
    if (g->held)
        timerfd_unlock_shared(g->fd);
}
static struct timerfd_lock_guard timerfd_lock_guard(unsigned fd) {
    return (struct timerfd_lock_guard){fd, timerfd_lock_shared(fd)};
}

static int64_t timerfd_next_value(unsigned fd) {
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        return atomic_load(&s->next);
#endif
    return handles[fd].timer_next;
}
static int64_t timerfd_period_value(unsigned fd) {
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        return atomic_load(&s->period);
#endif
    return handles[fd].timer_period;
}
static uint64_t timerfd_ticks_value(unsigned fd) {
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        return atomic_load(&s->ticks);
#endif
    return handles[fd].counter;
}
static int64_t timerfd_timeout_value(unsigned fd, unsigned index) {
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        return atomic_load(index ? &s->rtc_offset : &s->rtc_flags);
#endif
    return handles[fd].timeout[index];
}
static unsigned timerfd_status_value(unsigned fd) {
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        return atomic_load(&s->event.flags);
#endif
    return handles[fd].flags;
}
static void timerfd_store_next(unsigned fd, int64_t value) {
    handles[fd].timer_next = value;
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        atomic_store(&s->next, value);
#endif
}
static void timerfd_store_period(unsigned fd, int64_t value) {
    handles[fd].timer_period = value;
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        atomic_store(&s->period, value);
#endif
}
static void timerfd_store_ticks(unsigned fd, uint64_t value) {
    handles[fd].counter = value;
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        atomic_store(&s->ticks, value);
#endif
}
static void timerfd_store_timeout(unsigned fd, unsigned index, int64_t value) {
    handles[fd].timeout[index] = value;
#ifdef FL_TIMERFD_SHARED_STATE
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        atomic_store(index ? &s->rtc_offset : &s->rtc_flags, value);
#endif
}

static int64_t timerfd_ns(struct fl_timespec t) {
    if (t.sec < 0 || (uint64_t)t.nsec >= 1000000000)
        return -1;
    if (t.sec > (INT64_MAX - t.nsec) / 1000000000)
        return INT64_MAX;
    return t.sec * 1000000000 + t.nsec;
}
static struct fl_timespec timerfd_ts(int64_t ns) {
    return (struct fl_timespec){ns / 1000000000, ns % 1000000000};
}
static int64_t timerfd_add(int64_t now, int64_t delta) {
    return now > INT64_MAX - delta ? INT64_MAX : now + delta;
}
static long timerfd_create_guest(int clock, unsigned flags) {
    if (flags & ~0x80800u)
        return -22;
    if (clock == 8 || clock == 9 || clock == FL_CLOCK_POWEROFF_ALARM) {
        // Huawei fs/timerfd.c checks WAKE_ALARM on create only for 8/9,
        // and on settime for all three alarm clocks.
        if (clock != FL_CLOCK_POWEROFF_ALARM && !guest_timerfd_alarm_capable())
            return -1;
        if (!fl_rtc_alarm_available(clock))
            return -95;
    } else if (clock != 0 && clock != 1 && clock != 7)
        return -22;
    for (int fd = fd_find(3, 0), end = (int)guest_nofile_limit(); fd < end; ++fd) {
        if (handles[fd].file)
            continue;
        if (zx_timer_create(0, ZX_CLOCK_MONOTONIC, &handles[fd].event))
            return -12;
        handles[fd].kind = clock;
        handles[fd].flags = 2 | (flags & 0x800);
        handles[fd].cloexec = !!(flags & 0x80000);
        handles[fd].timer_next = 0;
        handles[fd].timer_period = 0;
        handles[fd].counter = 0;
        handles[fd].timeout[0] = handles[fd].timeout[1] = 0;
        fd_set_file(fd, &timer_node);
        return fd;
    }
    return -24;
}
static int timerfd_program(unsigned fd, int64_t due) {
    zx_handle_t timer = handles[fd].event;
    if (due ? zx_timer_set(timer, due, 0) : zx_timer_cancel(timer))
        return -5;
    timerfd_store_next(fd, due);
    return 0;
}
// Sentinel in timeout[1] for a canceled-on-set timer, mirroring Linux moffs == KTIME_MAX.
#define TIMERFD_MOFS_CANCELED INT64_MIN
static int timerfd_update_rtc(unsigned fd) {
    if (!timerfd_timeout_value(fd, 0))
        return 0;
    int64_t real, mono;
    int rc = fl_realtime_sample(&real, &mono);
    if (rc)
        return rc;
    int64_t offset = real - mono, prev = timerfd_timeout_value(fd, 1);
    if (prev == offset || prev == TIMERFD_MOFS_CANCELED)
        return 0;
    if (timerfd_timeout_value(fd, 0) & 2) {
        // Linux timerfd_clock_was_set: record cancellation once and wake pollers.
        timerfd_store_timeout(fd, 1, TIMERFD_MOFS_CANCELED);
        if (handles[fd].event && zx_timer_set(handles[fd].event, 1, 0))
            return -5;
        return 0;
    }
    timerfd_store_timeout(fd, 1, offset);
    if (!timerfd_next_value(fd))
        return 0;
    int64_t next = timerfd_next_value(fd);
    if (__builtin_add_overflow(next, prev, &next) || __builtin_sub_overflow(next, offset, &next))
        return -75;
    return timerfd_program(fd, next > 0 ? next : 1);
}
static int timerfd_canceled(unsigned fd) {
    if (timerfd_timeout_value(fd, 1) != TIMERFD_MOFS_CANCELED)
        return 0;
    int64_t real, mono;
    timerfd_store_timeout(fd, 1, fl_realtime_sample(&real, &mono) ? 0 : real - mono);
    return 1;
}
static long timerfd_read_guest(unsigned original, uintptr_t address, size_t length) {
    if (length < 8)
        return -22;
    if (address < 4096)
        return -14;
    for (;;) {
        unsigned fd = description(original);
        {
            struct timerfd_lock_guard guard __attribute__((cleanup(timerfd_lock_guard_drop))) =
                timerfd_lock_guard(fd);
            (void)guard;
            int rc = timerfd_update_rtc(fd);
            if (rc)
                return rc;
            if (timerfd_canceled(fd)) {
                timerfd_store_ticks(fd, 0);
                if (timerfd_program(fd, 0))
                    return -5;
                return -125; // ECANCELED, once per clock-set event
            }
            int64_t now = zx_clock_get_monotonic(), due = timerfd_next_value(fd);
            int64_t period = timerfd_period_value(fd);
            uint64_t ticks = timerfd_ticks_value(fd);
            if (due && due <= now) {
                int64_t next = period ? timerfd_add(now, period - (now - due) % period) : 0;
                ticks += 1 + (period ? (now - due) / period : 0);
                if (timerfd_program(fd, next))
                    return -5;
            } else if (ticks && timerfd_program(fd, due))
                return -5;
            if (ticks) {
                // The shared lock makes this one consuming read across every
                // runner, rather than a copied counter in each child.
                timerfd_store_ticks(fd, 0);
                return copyout(address, &ticks, sizeof ticks);
            }
        }
        if (timerfd_status_value(fd) & 0x800)
            return -11;
        if (guest_timerfd_interrupted())
            return -4;
        zx_handle_t timer = handles[original].event;
        guest_wait_unlock();
        int status = zx_object_wait_one(timer, ZX_TIMER_SIGNALED, zx_deadline_after(10000000), NULL);
        guest_wait_lock();
        if (handles[original].file != &timer_node || handles[original].event != timer)
            return -9;
        if (status && status != ZX_ERR_TIMED_OUT)
            return -5;
    }
}
static long guest_timerfd(long nr, uint64_t *x) {
    if (nr == FL_timerfd_create)
        return timerfd_create_guest(x[0], x[1]);
    int set = nr == FL_timerfd_settime;
    unsigned flags = set ? (unsigned)x[1] : 0;
    struct fl_timespec requested[2] = {0}, old[2];
    if (set && (x[2] < 4096 || __arch_copy_from_user(requested, (void *)x[2], sizeof requested)))
        return -14;
    int64_t period = timerfd_ns(requested[0]), due = timerfd_ns(requested[1]);
    if (period < 0 || due < 0 || (flags & ~3u))
        return -22;
    unsigned original = (unsigned)x[0];
    if (original >= MAXFD || !by_fd(original))
        return -9;
    if (by_fd(original) != &timer_node)
        return -22;
    if (nr == FL_read)
        return timerfd_read_guest(original, x[1], x[2]);
    if (nr == FL_write)
        return -22;
    unsigned fd = description(original);
    struct timerfd_lock_guard guard __attribute__((cleanup(timerfd_lock_guard_drop))) =
        timerfd_lock_guard(fd);
    (void)guard;
    if (nr == FL_ioctl) {
        if ((unsigned)x[1] != 0x40085400u) // TFD_IOC_SET_TICKS
            return -25;
        uint64_t ticks;
        if (x[2] < 4096 || __arch_copy_from_user(&ticks, (void *)x[2], sizeof ticks))
            return -14;
        if (!ticks)
            return -22;
        int crc = timerfd_update_rtc(fd);
        if (crc)
            return crc;
        if (timerfd_canceled(fd)) {
            if (timerfd_program(fd, 0))
                return -5;
            return -125;
        }
        if (zx_timer_set(handles[fd].event, 1, 0))
            return -5;
        timerfd_store_ticks(fd, ticks);
        return 0;
    }
    int rc = timerfd_update_rtc(fd);
    if (rc)
        return rc;
    int64_t now = zx_clock_get_monotonic(), prev = timerfd_next_value(fd);
    int64_t step = timerfd_period_value(fd);
    // Report the next interval without consuming the unread expiration count.
    int64_t left = prev > now ? prev - now : prev && step ? step - (now - prev) % step : 0;
    old[0] = timerfd_ts(step);
    old[1] = timerfd_ts(left);
    if (set) {
        unsigned clock = handles[fd].kind;
        int poweroff = clock == FL_CLOCK_POWEROFF_ALARM;
        if ((clock == 8 || clock == 9 || poweroff) && !guest_timerfd_alarm_capable())
            return -1;
        int track_rtc = (clock == 0 || clock == 8) && (flags & 1);
        int absolute_rtc = due && ((flags & 1) && (clock == 0 || clock == 8 || poweroff));
        int64_t offset = 0;
        if (absolute_rtc) {
            int64_t real, mono;
            int status = fl_realtime_sample(&real, &mono);
            if (status)
                return status;
            offset = real - mono;
            due = due <= real ? mono - (real - due) : timerfd_add(mono, due - real);
            if (due <= 0)
                due = 1;
        } else if (due && !(flags & 1))
            due = timerfd_add(now, due);
        if (timerfd_program(fd, due))
            return -5;
        if (poweroff) {
            // The kernel passes the original it_value.tv_sec to the RTC,
            // independently of the high-resolution descriptor deadline.
            int status = fl_rtc_poweroff_alarm(requested[1].sec);
            if (status) {
                if (timerfd_program(fd, prev))
                    return -5;
                return status;
            }
        }
        timerfd_store_timeout(fd, 0, track_rtc ? flags : 0);
        timerfd_store_timeout(fd, 1, track_rtc ? offset : 0);
        timerfd_store_period(fd, period);
        timerfd_store_ticks(fd, 0);
        if (rc)
            return rc;
    }
    uintptr_t out = x[set ? 3 : 1];
    return (!set || out) && (out < 4096 || copyout(out, old, sizeof old) < 0) ? -14 : 0;
}

#ifdef FL_TIMERFD_SHARED_STATE
// Migrate the existing scalar description once, under the guest gate. All
// subsequent operations use the mapped atomics, including in the parent.
static int timerfd_fork_prepare(unsigned fd) {
    if (fd >= MAXFD || handles[fd].file != &timer_node || description(fd) != fd ||
        !handles[fd].event)
        return -EINVAL;
    struct timerfd_shared *s = timerfd_shared(fd);
    if (s)
        return s->magic == TIMERFD_SHARED_MAGIC && s->version == 1 &&
               s->clock == handles[fd].kind && handles[fd].event_vmo ? 0 : -EINVAL;
    zx_handle_t vmo = 0;
    uintptr_t address = 0;
    if (zx_vmo_create(4096, 0, &vmo))
        return -ENOMEM;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, vmo, 0, 4096, &address)) {
        zx_handle_close(vmo);
        return -ENOMEM;
    }
    s = (struct timerfd_shared *)address;
    memset(s, 0, 4096);
    s->magic = TIMERFD_SHARED_MAGIC;
    s->version = 1;
    s->clock = handles[fd].kind;
    atomic_init(&s->next, handles[fd].timer_next);
    atomic_init(&s->period, handles[fd].timer_period);
    atomic_init(&s->rtc_flags, handles[fd].timeout[0]);
    atomic_init(&s->rtc_offset, handles[fd].timeout[1]);
    atomic_init(&s->ticks, handles[fd].counter);
    atomic_init(&s->event.flags, handles[fd].flags);
    handles[fd].event_state = &s->event;
    handles[fd].event_vmo = vmo;
    return 0;
}

// Validate before publishing the descriptor. On error the caller still owns
// vmo and no fd-table field has been changed.
static int timerfd_fork_attach(unsigned fd, zx_handle_t vmo, unsigned clock) {
    if (fd >= MAXFD || handles[fd].file || description(fd) != fd || !vmo)
        return -EINVAL;
    uint64_t bytes = 0;
    uintptr_t address = 0;
    if (zx_vmo_get_size(vmo, &bytes) || bytes != 4096)
        return -EINVAL;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, vmo, 0, 4096, &address))
        return -ENOMEM;
    struct timerfd_shared *s = (struct timerfd_shared *)address;
    int bad = s->magic != TIMERFD_SHARED_MAGIC || s->version != 1 ||
              s->clock != clock || s->reserved || atomic_load(&s->lock) ||
              atomic_load(&s->next) < 0 || atomic_load(&s->period) < 0 ||
              (atomic_load(&s->rtc_flags) & ~3);
    if (bad) {
        zx_vmar_unmap(zx_vmar_root_self(), address, 4096);
        return -EINVAL;
    }
    handles[fd].event_state = &s->event;
    handles[fd].event_vmo = vmo;
    return 0;
}
#endif
