// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/fl_port.h>
#include <liblinux/thread.h>
#include <liblinux/stall-diag.h>
#include <zircon/syscalls.h>
#include <liblinux/hung.h>
#include <stdatomic.h>
#include <string.h>
#include <threads.h>

struct liblinux_wchan_info {
    char *name;
    unsigned int name_len;
    unsigned long offset;
    unsigned long size;
};

static pthread_t futex_watch_tid;
static _Atomic int futex_watch_ready;
static _Atomic uintptr_t futex_active_word;
static _Atomic int futex_active_expected;
static _Atomic int64_t futex_active_timeout;
static _Atomic uintptr_t futex_active_lr;
static char futex_active_wchan[64];

void fl_pal_futex_watch(pthread_t tid) {
    futex_watch_tid = tid;
    atomic_store_explicit(&futex_watch_ready, 1, memory_order_release);
}

static inline __attribute__((always_inline))
void futex_watch_enter(volatile int *word, int expected, unsigned long long timeout,
                       const struct liblinux_wchan_info *info, uintptr_t lr) {
    char name[64] = {0};
    name[0] = '?';
    if (info && info->name) {
        size_t n = strnlen(info->name, 63);
        if (n) {
            memcpy(name, info->name, n);
            name[n] = 0;
        }
    }
    memcpy(futex_active_wchan, name, sizeof name);
    atomic_store_explicit(&futex_active_expected, expected, memory_order_relaxed);
    atomic_store_explicit(&futex_active_timeout,
                          timeout > INT64_MAX ? -1LL : (int64_t)timeout, memory_order_relaxed);
    atomic_store_explicit(&futex_active_lr, lr, memory_order_relaxed);
    atomic_store_explicit(&futex_active_word, (uintptr_t)word, memory_order_relaxed);
}

static void futex_watch_leave(void) {
    atomic_store_explicit(&futex_active_word, 0, memory_order_relaxed);
}

void fl_pal_futex_snapshot(uintptr_t *word, int *expected, int64_t *timeout,
                           uintptr_t *lr, char *wchan, unsigned cap) {
    if (word)
        *word = atomic_load_explicit(&futex_active_word, memory_order_relaxed);
    if (expected)
        *expected = atomic_load_explicit(&futex_active_expected, memory_order_relaxed);
    if (timeout)
        *timeout = atomic_load_explicit(&futex_active_timeout, memory_order_relaxed);
    if (lr)
        *lr = atomic_load_explicit(&futex_active_lr, memory_order_relaxed);
    if (wchan && cap) {
        unsigned i = 0;
        for (; i + 1 < cap; ++i) {
            char c = futex_active_wchan[i];
            wchan[i] = c;
            if (!c)
                break;
        }
        wchan[i] = 0;
    }
}

// Watch only waits tagged by liblinux __generate_futex_flags(). The
// original Zircon wait, deadline and wake counts must not be split by
// diagnostics: a second wait could lose a concurrent wake. Entries live
// until the monitored thread has removed its own stack record.
static struct hung_wait *hung_head;
static atomic_uint hung_seconds;
static mtx_t hung_lock;
static zx_handle_t hung_changed;
static once_flag hung_once = ONCE_FLAG_INIT;
static int hung_started;
static int64_t hung_next = ZX_TIME_INFINITE;
static int hung_monitor(void *unused) {
    (void)unused;
    for (;;) {
        mtx_lock(&hung_lock);
        zx_object_signal(hung_changed, ZX_USER_SIGNAL_0, 0);
        unsigned missed = fl_pal_hung_scan(hung_head, atomic_load(&hung_seconds),
                                           zx_clock_get_monotonic(), &hung_next);
        int64_t deadline = hung_next;
        mtx_unlock(&hung_lock);
        if (missed) {
            const char msg[] = "FL_HGUARD liblinux tagged futex exceeded hung_task_timeout_secs\n";
            zx_debug_write(msg, sizeof msg - 1);
        }
        int rc = zx_object_wait_one(hung_changed, ZX_USER_SIGNAL_0, deadline, NULL);
        if (rc && rc != ZX_ERR_TIMED_OUT) {
            mtx_lock(&hung_lock);
            atomic_store(&hung_seconds, 0);
            hung_started = 0;
            mtx_unlock(&hung_lock);
            const char msg[] = "FL_HGUARD monitor error\n";
            zx_debug_write(msg, sizeof msg - 1);
            return 1;
        }
    }
}
static void hung_start(void) {
    thrd_t t;
    if (mtx_init(&hung_lock, mtx_plain) != thrd_success)
        return;
    if (!zx_event_create(0, &hung_changed)) {
        hung_started = 1;
        if (thrd_create(&t, hung_monitor, NULL) == thrd_success) {
            thrd_detach(t);
            return;
        }
        hung_started = 0;
        zx_handle_close(hung_changed);
        hung_changed = 0;
    }
}
int fl_pal_hung_timeout(uint32_t seconds) {
    call_once(&hung_once, hung_start);
    if (!hung_changed)
        return -12;
    mtx_lock(&hung_lock);
    int rc = hung_started ? 0 : -5;
    if (!rc) {
        atomic_store(&hung_seconds, seconds);
        zx_object_signal(hung_changed, 0, ZX_USER_SIGNAL_0);
    }
    mtx_unlock(&hung_lock);
    return rc;
}
static int hung_track(struct hung_wait *item) {
    if (!atomic_load(&hung_seconds))
        return 0;
    mtx_lock(&hung_lock);
    unsigned seconds = atomic_load(&hung_seconds);
    if (seconds && fl_pal_hung_push(&hung_head, item, zx_clock_get_monotonic(), seconds, &hung_next))
        zx_object_signal(hung_changed, 0, ZX_USER_SIGNAL_0);
    mtx_unlock(&hung_lock);
    return seconds != 0;
}
static void hung_untrack(struct hung_wait *item) {
    mtx_lock(&hung_lock);
    fl_pal_hung_pop(&hung_head, item);
    mtx_unlock(&hung_lock);
}
int liblinux_pal_futex_timedwait_ex(volatile int *word, int expected, unsigned long long timeout,
                                    unsigned long flags, const struct liblinux_wchan_info *info) {
    if (!word || ((uintptr_t)word & 3) || flags & ~31UL)
        return -22;
    static _Thread_local int in_rec;
    int recording = !in_rec && atomic_load_explicit(&futex_watch_ready, memory_order_acquire) &&
        pthread_equal(pthread_self(), futex_watch_tid);
    if (recording) {
        in_rec = 1;
        futex_watch_enter(word, expected, timeout, info, (uintptr_t)__builtin_return_address(0));
    }
    int64_t deadline = timeout > INT64_MAX ? ZX_TIME_INFINITE : zx_deadline_after(timeout);
    struct hung_wait item;
    int tracked = (flags & FL_PAL_FUTEX_TIMEDOUT_DETECT) && hung_track(&item);
    int rc = zx_futex_wait((zx_futex_t *)word, expected, ZX_HANDLE_INVALID, deadline);
    if (recording) {
        futex_watch_leave();
        in_rec = 0;
    }
    if (tracked)
        hung_untrack(&item);
    // A parked kthread can be assigned a different CPU before it wakes.
    // Failed waits yield in arch/liblinux/kernel/sched/core.c.
    if (!rc && liblinux_pal_is_thread_ctx())
        fl_cpu_resume();
    return rc == ZX_ERR_BAD_STATE ? -11 : rc == ZX_ERR_TIMED_OUT ? -110 : rc ? -14 : 0;
}
int liblinux_pal_futex_timedwait(volatile int *word, int expected, unsigned long long timeout,
                                 unsigned long flags) {
    return liblinux_pal_futex_timedwait_ex(word, expected, timeout, flags, 0);
}
int liblinux_pal_futex_wake_ex(volatile int *word, unsigned flags) {
    (void)flags;
    if (!word || ((uintptr_t)word & 3))
        return -22;
    // Zircon reports completion, not the number of awakened threads.
    return zx_futex_wake((zx_futex_t *)word, UINT32_MAX) ? -14 : 0;
}
int liblinux_pal_futex_wake(volatile int *word) { return liblinux_pal_futex_wake_ex(word, 0); }

// Linux userspace needs wake counts and bitset selection, neither of which
// zx_futex_wake provides. Keep the guest queues separate from PAL internal
// waits. The queue mutex orders compare/enqueue, timeout, requeue and wake.
struct waiter {
    uintptr_t address;
    uint32_t mask;
    zx_futex_t done;
    struct waiter *next;
};
static struct waiter *first, *last;
static once_flag init_lock = ONCE_FLAG_INIT;
static mtx_t queue_lock;
static int ready;
static void initialize(void) { ready = mtx_init(&queue_lock, mtx_plain) == thrd_success; }
static int acquire_queue(void) {
    call_once(&init_lock, initialize);
    return ready && mtx_lock(&queue_lock) == thrd_success;
}
static void detach(struct waiter *prev, struct waiter *item) {
    if (prev)
        prev->next = item->next;
    else
        first = item->next;
    if (last == item)
        last = prev;
}
static int matches(uintptr_t address, int value) {
    int actual;
    if (__arch_copy_from_user(&actual, (const void *)address, sizeof actual))
        return -14;
    return actual == value ? 0 : -11;
}
int zircon_guest_wait(uintptr_t address, int value, uint32_t mask, int64_t deadline) {
    return zircon_guest_wait_observed(address, value, mask, deadline, NULL);
}
extern void fl_futex_signal_watch(zx_futex_t *, zx_handle_t) __attribute__((weak));
int zircon_guest_wait_observed(uintptr_t address, int value, uint32_t mask, int64_t deadline,
                               void (*boundary)(int)) {
    if (!mask || (address & 3))
        return -22;
    if (!acquire_queue())
        return -12;
    int rc = matches(address, value);
    if (rc) {
        mtx_unlock(&queue_lock);
        return rc;
    }
    struct waiter item = {.address = address, .mask = mask, .done = 0};
    if (last)
        last->next = &item;
    else
        first = &item;
    last = &item;
    mtx_unlock(&queue_lock);
    // An unsuccessful value comparison is never a scheduler block.
    // Never enter the runner gate while holding the queue lock.
    if (boundary && !atomic_load(&item.done) && deadline > zx_clock_get_monotonic()) {
        boundary(1);
        if (fl_futex_signal_watch)
            fl_futex_signal_watch(&item.done, ZX_HANDLE_INVALID);
        rc = zx_futex_wait(&item.done, 0, ZX_HANDLE_INVALID, deadline);
        if (fl_futex_signal_watch)
            fl_futex_signal_watch(NULL, ZX_HANDLE_INVALID);
        boundary(0);
    } else {
        rc = zx_futex_wait(&item.done, 0, ZX_HANDLE_INVALID, deadline);
    }
    mtx_lock(&queue_lock);
    // A wake racing with a timeout owns the result if it removed us first.
    if (atomic_load(&item.done) == 1)
        rc = 0;
    else {
        struct waiter *prev = NULL;
        for (struct waiter *w = first; w; prev = w, w = w->next)
            if (w == &item) {
                detach(prev, w);
                break;
            }
        rc = rc == ZX_ERR_TIMED_OUT ? -110 : -4;
    }
    mtx_unlock(&queue_lock);
    return rc;
}
static int select_locked(uintptr_t address, uint32_t count, uint32_t mask, uintptr_t dest,
                         uint32_t move) {
    int rc = 0;
    struct waiter *prev = NULL, *w = first;
    struct waiter *moved = NULL, *tail = NULL;
    while (w && (count || move)) {
        struct waiter *next = w->next;
        if (w->address == address && (mask & w->mask)) {
            detach(prev, w);
            if (count) {
                count--;
                atomic_store(&w->done, 1);
                zx_futex_wake(&w->done, 1);
            } else {
                move--;
                w->address = dest;
                w->next = NULL;
                if (tail)
                    tail->next = w;
                else
                    moved = w;
                tail = w;
            }
            rc++;
        } else
            prev = w;
        w = next;
    }
    if (tail) {
        if (last)
            last->next = moved;
        else
            first = moved;
        last = tail;
    }
    return rc;
}

// Linux 6.6 kernel/futex/waitwake.c. The caller holds the guest VM gate
// and has verified that the second word is a writable, resident guest
// mapping. Compare the signed value *before* the atomic modification.
// Queue locking excludes insertion and requeue between both wake scans.
int zircon_guest_wake_op(uintptr_t address, uint32_t count, uintptr_t second,
                         uint32_t count2, uint32_t encoded) {
    if ((address | second) & 3)
        return -22;
    unsigned op = (encoded >> 28) & 7, cmp = (encoded >> 24) & 15;
    uint32_t arg = (int32_t)(encoded << 8) >> 20;
    int32_t expected = (int32_t)(encoded << 20) >> 20;
    if (encoded & 0x80000000u)
        arg = 1u << (arg & 31);
    if (op > 4)
        return -38;
    if (!acquire_queue())
        return -12;
    _Atomic uint32_t *word = (_Atomic uint32_t *)second;
    int32_t before;
    switch (op) {
    case 0: before = atomic_exchange(word, arg); break;
    case 1: before = atomic_fetch_add(word, arg); break;
    case 2: before = atomic_fetch_or(word, arg); break;
    case 3: before = atomic_fetch_and(word, ~arg); break;
    default: before = atomic_fetch_xor(word, arg); break;
    }
    int match;
    switch (cmp) {
    case 0: match = before == expected; break;
    case 1: match = before != expected; break;
    case 2: match = before < expected; break;
    case 3: match = before <= expected; break;
    case 4: match = before >= expected; break;
    case 5: match = before > expected; break;
    default:
        mtx_unlock(&queue_lock);
        return -38;
    }
    int rc = select_locked(address, count, UINT32_MAX, 0, 0);
    if (match)
        rc += select_locked(second, count2, UINT32_MAX, 0, 0);
    mtx_unlock(&queue_lock);
    return rc;
}
static int select_waiters(uintptr_t address, uint32_t count, uint32_t mask, uintptr_t dest,
                          uint32_t move, const int *expected) {
    if (!mask || (address & 3))
        return -22;
    if (!acquire_queue())
        return -12;
    int rc = expected ? matches(address, *expected) : 0;
    if (rc) {
        mtx_unlock(&queue_lock);
        return rc;
    }
    rc = select_locked(address, count, mask, dest, move);
    mtx_unlock(&queue_lock);
    return rc;
}
int zircon_guest_wake_local(uintptr_t address, uint32_t count, uint32_t mask) {
    return select_waiters(address, count, mask, 0, 0, NULL);
}
#define FL_SHARED_FUTEX_WEAK __attribute__((weak))
int fl_guest_shared_wake(uintptr_t address, uint32_t count, uint32_t mask, int *shared) FL_SHARED_FUTEX_WEAK;
int fl_guest_shared_wake(uintptr_t address, uint32_t count, uint32_t mask, int *shared) {
    (void)address;
    (void)count;
    (void)mask;
    *shared = 0;
    return 0;
}
int zircon_guest_wake(uintptr_t address, uint32_t count, uint32_t mask) {
    // CLONE_CHILD_CLEARTID and robust-list cleanup predate explicit futex
    // flags. Preserve their historical wake of the local queue, then wake the
    // broker key too when this VA is MAP_SHARED. A finite count is global
    // across both key classes rather than being spent once in each queue.
    int local = zircon_guest_wake_local(address, count, mask);
    if (local < 0 || !count || !fl_guest_shared_wake)
        return local;
    uint32_t used = (uint32_t)local < count ? (uint32_t)local : count;
    int shared = 0;
    int broker = fl_guest_shared_wake(address, count - used, mask, &shared);
    if (broker < 0)
        return broker;
    return local + broker;
}
int zircon_guest_requeue(uintptr_t address, uint32_t count, uintptr_t dest, uint32_t move,
                         const int *expected) {
    if (!dest || (dest & 3) || address == dest || count > INT32_MAX || move > INT32_MAX)
        return -22;
    // Linux futex_requeue keys uaddr2 with FUTEX_READ before moving waiters.
    // Moving to an unmapped word would strand them away from all real wakers.
    int probe;
    if (__arch_copy_from_user(&probe, (const void *)dest, sizeof probe))
        return -14;
    return select_waiters(address, count, UINT32_MAX, dest, move, expected);
}
