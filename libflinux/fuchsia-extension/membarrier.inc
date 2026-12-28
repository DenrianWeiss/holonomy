// SPDX-License-Identifier: GPL-2.0-only
// Odd epochs are executing (or entering) the restricted guest. Every exit
// publishes an even epoch only after a full ARM64 barrier. Sleeping supervisors
// must pass the entry fence before executing another guest instruction.
struct restricted_epoch {
    _Atomic uint64_t epoch;
    _Atomic zx_handle_t thread;
    _Atomic unsigned in_guest;
    _Atomic unsigned trace_hold;
    const zx_restricted_state_t *state;
    uintptr_t saved_sp, saved_fp;
    _Atomic uintptr_t saved_pc;
};
static struct restricted_epoch restricted[FL_THREAD_SLOTS];

// Direct userboot tests use stable vDSO. Only a runner that actually enters
// restricted mode requires the next vDSO's zx_restricted_kick symbol.
typedef zx_status_t (*restricted_kick_fn)(zx_handle_t, uint32_t);
static _Atomic(restricted_kick_fn) restricted_kick;
static int itimer_kick(unsigned slot) {
    restricted_kick_fn kick = atomic_load(&restricted_kick);
    return kick ? kick(atomic_load(&restricted[slot].thread), 0) : ZX_ERR_NOT_SUPPORTED;
}
#include "futex-signal.inc"
static void signal_kick_running(unsigned slot) {
    interrupt_futex(slot);
    if (atomic_load(&restricted[slot].epoch) & 1)
        itimer_kick(slot);
}
static _Atomic int virtual_itimer_running;
static void itimer_boundary(struct restricted_epoch *e, int entering);

// Starnix issues an InstructionStream barrier for SYNC_CORE. This SDK has
// restricted_kick but no system_barrier. Rendezvous only with this address
// space. DMB from a C11 fence alone does not synchronize instruction fetch.
// The publisher is still responsible for D/I cache maintenance on new code.
static _Atomic uint64_t sync_core_request;
static _Thread_local uint64_t sync_core_seen;
static void sync_core_boundary(void) {
    uint64_t request = atomic_load(&sync_core_request);
    if (request != sync_core_seen) {
        __asm__ volatile("dsb ish\n\tisb" ::: "memory");
        sync_core_seen = request;
    }
}

static int enter_guest(struct restricted_epoch *e, struct simd *fp) {
    if (!atomic_load_explicit(&restricted_kick, memory_order_relaxed))
        atomic_store(&restricted_kick, zx_restricted_kick);
    atomic_store(&e->in_guest, 1);
    if (atomic_load(&virtual_itimer_running))
        itimer_boundary(e, 1);
    atomic_fetch_add(&e->epoch, 1);
    atomic_thread_fence(memory_order_seq_cst);
    // Publish the odd epoch first: a racing caller must either kick us or
    // have already published its request before this check. This also
    // handles an inactive supervisor waking up after a completed barrier.
    sync_core_boundary();
    // A signal queued between deliver_signal and publication of the odd
    // epoch observed an inactive thread and did not kick it. Recheck after
    // publication so that either this check or the sender wakes the loop.
    uint64_t pending = atomic_load(&signals[e - restricted].queued) |
                       atomic_load(&shared_signals.pending);
    // BBox may observe a sleeping thread at its syscall boundary or kick a
    // running thread. Publish the three guest registers before the even
    // epoch. No stack read or VM query occurs on this fast path.
    int held = atomic_load(&e->trace_hold);
    int reason = ZX_RESTRICTED_REASON_KICK;
    if (!held && !(pending & ~blocked) && !atomic_load(&signal_kill_pending)) {
        reason = fl_enter(fp);
        if (e->state && reason >= 0) {
            e->saved_sp = e->state->sp;
            e->saved_fp = e->state->x[29];
            atomic_store_explicit(&e->saved_pc, e->state->pc, memory_order_relaxed);
        }
    }
    atomic_thread_fence(memory_order_seq_cst);
    sync_core_boundary();
    atomic_fetch_add(&e->epoch, 1);
    atomic_store(&e->in_guest, 0);
    if (atomic_load(&virtual_itimer_running))
        itimer_boundary(e, 0);
    if (held) {
        // The holder owns gate. Only wait after publishing an even epoch.
        GATE_LOCK();
        GATE_UNLOCK();
    }
    return reason;
}

static long guest_membarrier(unsigned cmd, unsigned flags) {
    enum { expedited = 8, registration = 16, sync_core = 32, register_sync = 64,
           get_registrations = 512 };
    if (flags)
        return -22;
    if (cmd == 0)
        return expedited | registration | sync_core | register_sync | get_registrations;
    if (cmd == registration || cmd == register_sync) {
        // Independent readiness bits follow the mm across fork; exec clears both.
        atomic_fetch_or_explicit(&barrier_registered, cmd, memory_order_release);
        return 0;
    }
    unsigned ready = atomic_load_explicit(&barrier_registered, memory_order_acquire);
    if (cmd == get_registrations) {
        // Linux kernel/sched/membarrier.c sets PRIVATE_EXPEDITED state for
        // SYNC_CORE too. GET reports that state even though the private
        // data barrier separately requires PRIVATE_EXPEDITED_READY.
        return (ready & register_sync) ? (register_sync | registration) : ready & registration;
    }
    if (cmd != expedited && cmd != sync_core)
        return -22;
    if (!(ready & (cmd == expedited ? registration : register_sync)))
        return -1;
    // The guest gate protects thread handle lifetime. Leaving restricted mode
    // does not require the gate, including if the kick raced with a syscall.
    long rc = 0;
    GATE_LOCK();
    atomic_thread_fence(memory_order_seq_cst);
    if (cmd == sync_core) {
        // Complete the issuer's prior stores before requesting remote ISBs.
        __asm__ volatile("dsb ish" ::: "memory");
        atomic_fetch_add(&sync_core_request, 1);
    }
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        struct restricted_epoch *e = restricted + i;
        uint64_t seen = atomic_load(&e->epoch);
        if (!(seen & 1))
            continue;
        if (zx_restricted_kick(e->thread, 0) && atomic_load(&e->epoch) == seen) {
            rc = -5;
            break;
        }
        if (atomic_load(&e->epoch) != seen)
            continue;
        // Epoch publication on guest exit needs no gate, but the thread that
        // finishes leaving may need gate for follow-up work. Never hold gate
        // across an unbounded epoch wait.
        GATE_UNLOCK();
        unsigned spins = 0;
        while (atomic_load(&e->epoch) == seen) {
            if (++spins < 64)
                thrd_yield();
            else
                zx_nanosleep(zx_deadline_after(100000));
        }
        GATE_LOCK();
    }
    atomic_thread_fence(memory_order_seq_cst);
    if (cmd == sync_core)
        sync_core_boundary(); // Includes the single-threaded case.
    GATE_UNLOCK();
    return rc;
}
