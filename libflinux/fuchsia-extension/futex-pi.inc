// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 kernel/futex/pi.c, Starnix do_futex and the Zircon owner argument.
// The guest gate protects ownership handoff, the mapping and this FIFO.
// A contended thread sleeps on a private supervisor word while donating
// to the actual owner thread. No guest TID is ever a Zircon handle.
#define PI_DIED 0x40000000u
#define PI_WAITERS 0x80000000u
#define PI_TID 0x3fffffffu
struct guest_pi_waiter {
    uintptr_t address;
    unsigned tid, owner;
    zx_futex_t epoch;
    int result, complete;
    struct guest_pi_waiter *next;
};
static struct guest_pi_waiter *pi_queue;

static void pi_signal(struct guest_pi_waiter *w, unsigned owner, int done, int rc) {
    w->owner = owner;
    w->complete = done;
    w->result = rc;
    atomic_fetch_add(&w->epoch, 1);
    zx_futex_wake(&w->epoch, 1);
}
// Require a freshly validated writable guest word. Keep WAITERS on the
// handed-off lock so musl returns to the kernel on its next unlock.
static int futex_pi_release(uintptr_t address, unsigned tid, int death) {
    _Atomic uint32_t *word = (_Atomic uint32_t *)address;
    uint32_t old = atomic_load(word);
    if ((old & PI_TID) != tid)
        return death ? 0 : -1;
    struct guest_pi_waiter *next = pi_queue;
    while (next && (next->complete || next->address != address || next->owner != tid))
        next = next->next;
    uint32_t handoff = next ? next->tid | PI_WAITERS : 0;
    if (death)
        handoff |= PI_DIED | (old & PI_WAITERS);
    while (!atomic_compare_exchange_strong(word, &old, handoff))
        if ((old & PI_TID) != tid)
            return death ? 0 : -1;
    if (next) {
        // Rebind donations before returning to the former owner. Waiters
        // parked on the old thread re-enter the kernel with the new one.
        for (struct guest_pi_waiter *w = pi_queue; w; w = w->next)
            if (!w->complete && w->address == address && w->owner == tid)
                pi_signal(w, next->tid, w == next, 0);
    }
    return 0;
}
static int verify_futex_word(uintptr_t address) {
    struct robust_view view = {0};
    int rc = robust_regions(&view);
    if (!rc)
        rc = futex_writable(&view, address);
    free_snapshot_storage(&view.storage);
    return rc;
}
// Robust traversal handles marked entries first. A contended PI lock may
// also belong to a dying thread whose userspace list was incomplete.
static void futex_pi_exit(unsigned tid) {
    for (struct guest_pi_waiter *w = pi_queue; w; w = w->next) {
        if (w->complete || w->owner != tid)
            continue;
        int rc = verify_futex_word(w->address);
        if (!rc)
            rc = futex_pi_release(w->address, tid, 1);
        if (!w->complete && w->owner == tid)
            pi_signal(w, 0, 1, rc ? rc : -3);
    }
}
static int pi_cycle(unsigned tid, unsigned owner) {
    for (unsigned depth = 0; depth < FL_THREAD_SLOTS; ++depth) {
        if (owner == tid)
            return 1;
        struct guest_pi_waiter *p = pi_queue;
        while (p && (p->complete || p->tid != owner))
            p = p->next;
        if (!p)
            return 0;
        owner = p->owner;
    }
    return 1;
}
static int futex_pi_locked(uintptr_t address, unsigned cmd, zx_time_t deadline) {
    unsigned tid = fl_signal_reader();
    int rc = verify_futex_word(address);
    if (rc)
        return rc;
    if (cmd == 7)
        return futex_pi_release(address, tid, 0);
    _Atomic uint32_t *word = (_Atomic uint32_t *)address;
    uint32_t old = atomic_load(word);
    unsigned owner;
    for (;;) {
        owner = old & PI_TID;
        if (!owner) {
            if (atomic_compare_exchange_strong(word, &old, tid | (old & PI_DIED)))
                return 0;
            continue;
        }
        if (pi_cycle(tid, owner))
            return -35;
        unsigned slot = fl_thread_slot(owner, pid);
        if (!slot || !signals[slot].live)
            return -3;
        if (cmd == 8)
            return -11;
        if (old & PI_WAITERS || atomic_compare_exchange_strong(word, &old, old | PI_WAITERS))
            break;
    }
    struct guest_pi_waiter item = {.tid = tid, .owner = owner, .address = address};
    struct guest_pi_waiter **link = &pi_queue;
    while (*link)
        link = &(*link)->next;
    *link = &item;
    while (!item.complete) {
        unsigned slot = fl_thread_slot(item.owner, pid);
        zx_handle_t thread = slot ? atomic_load(&restricted[slot].thread) : 0, pinned;
        if (!thread || zx_handle_duplicate(thread, ZX_RIGHT_SAME_RIGHTS, &pinned)) {
            rc = -3;
            break;
        }
        int epoch = atomic_load(&item.epoch);
        guest_wait_unlock();
        int status = zx_futex_wait(&item.epoch, epoch, pinned, deadline);
        zx_handle_close(pinned);
        guest_wait_lock();
        if (item.complete) {
            rc = item.result;
            break;
        }
        if (status == ZX_ERR_TIMED_OUT) {
            rc = -110;
            break;
        }
        if (atomic_load(&item.epoch) != epoch)
            continue;
        if (status) {
            rc = status == ZX_ERR_INVALID_ARGS ? -35 : -4;
            break;
        }
    }
    // Earlier stack-owned waiters may have left while the gate was dropped.
    link = &pi_queue;
    while (*link != &item)
        link = &(*link)->next;
    *link = item.next;
    return rc;
}
static long atomic_futex_call(unsigned cmd, const uint64_t *x, zx_time_t deadline) {
    GATE_LOCK();
    int rc;
    if (cmd == 5) {
        uintptr_t second = x[4] & 0x00ffffffffffffffUL;
        rc = second & 3 ? -22 : verify_futex_word(second);
        if (!rc)
            rc = zircon_guest_wake_op(x[0], x[2], second, x[3], x[5]);
    } else {
        rc = futex_pi_locked(x[0], cmd, deadline);
    }
    GATE_UNLOCK();
    return rc;
}
#undef PI_TID
#undef PI_DIED
#undef PI_WAITERS
