// SPDX-License-Identifier: GPL-2.0-only
// Huawei ULWT kinfo. One guest process per runner. The gate protects all
// registrations, shared-page lifetime, wait subscriptions and notifications.
#include "blockaware.h"
static struct fl_ba block_process;
static _Thread_local struct fl_ba_thread block_worker;
static _Thread_local uintptr_t block_depth;
struct block_waiter {
    struct block_waiter *next;
    struct fl_ba_cond cond;
    struct signal_state *signal;
    int ready;
};
static struct block_waiter *block_waiters;

struct fl_ba *guest_block_state(void) {
    return fl_ba_ready(&block_process) ? &block_process : NULL;
}

static void block_changed(int force) {
    for (struct block_waiter *w = block_waiters; w; w = w->next) {
        if (w->ready || (!force && !fl_ba_match(&block_process, &w->cond)))
            continue;
        w->ready = 1;
        atomic_fetch_add(&w->signal->sequence, 1);
        zx_futex_wake(&w->signal->sequence, UINT32_MAX);
    }
    guest_block_notify();
}

// A nonzero musl TLS depth means an intentional FFRT sleep. Other waits
// are involuntary blocks. Do not retain a raw dereference across a wait.
static void block_transition(int entering) {
    if (!fl_ba_registered(&block_worker))
        return;
    uint64_t depth = 0;
    if (entering && __arch_copy_from_user(&depth, (void *)block_depth, sizeof depth))
        depth = 0;
    int rc = entering ? fl_ba_block(&block_process, &block_worker, depth)
                      : fl_ba_unblock(&block_process, &block_worker);
    if (!rc)
        block_changed(0);
}

static void block_futex_boundary(int entering) {
    if (!block_depth)
        return;
    GATE_LOCK();
    block_transition(entering);
    GATE_UNLOCK();
}
int guest_wait_observed(void) {
    return fl_ba_registered(&block_worker);
}
void guest_wait_unlock(void) {
    block_transition(1);
    unlock_guest();
}
void guest_wait_lock(void) {
    lock_guest();
    block_transition(0);
}

static void block_depart(void) {
    if (fl_ba_registered(&block_worker)) {
        fl_ba_exit(&block_process, &block_worker);
        block_changed(0);
    }
    block_depth = 0;
}

static void block_reset(void) {
    if (!guest_block_state())
        return;
    block_depart();
    fl_ba_destroy(&block_process);
    uintptr_t page = block_page;
    block_page = 0;
    vm_call(FL_munmap, (uint64_t[6]){page, 4096});
}

// The child inherits a private VMO at the same address. Never carry over
// counts, monitor endpoints or thread registrations from another process.
static int block_restore(uintptr_t addr) {
    if (block_page || !addr || (addr & 4095))
        return -22;
    memset((void *)addr, 0, 4096);
    int rc = fl_ba_init(&block_process, (void *)addr);
    if (!rc)
        block_page = addr;
    return rc;
}

static long block_initialize(uintptr_t out) {
    if (!out)
        return -14;
    int fresh = !block_page;
    if (fresh) {
        long addr = vm_call(FL_mmap, (uint64_t[6]){0, 4096, 3, 0x22, -1});
        if (addr < 0)
            return addr;
        int rc = block_restore(addr);
        if (rc) {
            vm_call(FL_munmap, (uint64_t[6]){addr, 4096});
            return rc;
        }
    }
    if (__arch_copy_to_user((void *)out, &block_page, sizeof block_page)) {
        if (fresh)
            block_reset();
        return -14;
    }
    return 0;
}

static long block_wait(uintptr_t arg) {
    struct block_waiter waiter = {.next = block_waiters};
    unsigned slot = fl_thread_slot(reader_tid, pid);
    if (!slot || !signals[slot].live)
        return -3;
    if (__arch_copy_from_user(&waiter.cond, (void *)arg, sizeof waiter.cond))
        return -14;
    if (!fl_ba_valid_cond(&waiter.cond))
        return -22;
    if (waiter.cond.check_ahead && fl_ba_match(&block_process, &waiter.cond))
        return 0;
    struct signal_state *s = waiter.signal = &signals[slot];
    block_waiters = &waiter;
    s->interruptible = 1;
    block_transition(1);
    while (!waiter.ready && !caught_signal(s)) {
        int seq = atomic_load(&s->sequence);
        GATE_UNLOCK();
        int rc = zx_futex_wait(&s->sequence, seq, ZX_HANDLE_INVALID, ZX_TIME_INFINITE);
        GATE_LOCK();
        if (rc && rc != ZX_ERR_BAD_STATE)
            break;
    }
    s->interruptible = 0;
    struct block_waiter **link = &block_waiters;
    while (*link != &waiter)
        link = &(*link)->next;
    *link = waiter.next;
    block_transition(0);
    return waiter.ready ? 0 : -4;
}

static long block_control(unsigned op, uintptr_t arg, uintptr_t extra, uintptr_t tp) {
    if (!op || op > 6)
        return -22;
    if (op == 1)
        return block_initialize(arg);
    if (!guest_block_state())
        return -22;
    if (op == 4)
        return block_wait(arg);
    if (op == 5) {
        block_changed(1);
        return 0;
    }
    if (op == 6)
        return guest_block_monitor((int)arg, extra);
    if (op == 2 && (arg >= 16 || fl_ba_registered(&block_worker)))
        return arg >= 16 ? -22 : -16;
    if (op == 3 && !fl_ba_registered(&block_worker))
        return -22;
    // AArch64 commercial musl addresses this u64 at TPIDR_EL0 - 56.
    uintptr_t depth = (tp & 0x00ffffffffffffffUL) - 56;
    struct guest_vma_info info;
    if ((depth & 7) || (!guest_vma_lookup(depth, &info) &&
                        (!stack || depth - (uintptr_t)stack > STACK_SIZE - sizeof(uint64_t))) ||
        (op == 3 && depth != block_depth) ||
        __arch_copy_to_user((void *)depth, &(uint64_t){0}, sizeof(uint64_t)))
        return -14;
    int rc = op == 2 ? fl_ba_register(&block_process, &block_worker, arg)
                     : fl_ba_unregister(&block_process, &block_worker);
    if (!rc) {
        block_depth = op == 2 ? depth : 0;
        block_changed(0);
    }
    return rc;
}
