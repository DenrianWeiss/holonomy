// Synchronous thread-directed signals within one guest process. The guest
// gate protects masks and queues. Only sleep after releasing the gate.
static _Thread_local unsigned reader_tid;
static struct signal_state {
    uint64_t mask, waiting;
    _Atomic uint64_t queued;
    unsigned short count[64];
    unsigned sender_uid[64];
    zx_futex_t sequence;
    int live, interruptible;
} signals[FL_THREAD_SLOTS];

#include "process-signals.inc"

#include "signal-frame.inc"
static void itimer_consumed(void);
static void posix_timer_dequeued(unsigned key, unsigned overrun);
static void posix_timer_reset(void);
static void posix_timer_thread_exit(unsigned slot);
static void itimer_thread_exit(unsigned slot);
static void robust_release(unsigned slot);
static void futex_pi_exit(unsigned tid);
#include "signal-queue.inc"

static long guest_sigaction(uint64_t *x) {
    unsigned sig = (unsigned)x[0];
    if (!sig || sig > 64 || x[3] != 8 || (x[1] && (sig == 9 || sig == 19)))
        return -22;
    struct guest_action next;
    if (x[1]) {
        if (__arch_copy_from_user(&next, (void *)x[1], sizeof next))
            return -14;
        if (next.handler > 1 && (next.handler & 3))
            return -22;
        next.mask &= ~((1UL << 8) | (1UL << 18));
    }
    GATE_LOCK();
    struct guest_action old = dispositions[sig - 1];
    if (x[1]) {
        if (sig == 17 && next.handler > 1) {
            int rc = fl_signal_watch_children();
            if (rc) {
                GATE_UNLOCK();
                return rc;
            }
        }
        dispositions[sig - 1] = next;
        if (next.handler == 1) {
            shared_signals.pending &= ~(1UL << (sig - 1));
            shared_signals.extra[sig - 1] = 0;
            for (unsigned i = 0; i < FL_THREAD_SLOTS; ++i) {
                drop_values(i, sig - 1, 1);
                signals[i].queued &= ~(1UL << (sig - 1));
                signals[i].count[sig - 1] = 0;
            }
            fl_signalfd_refresh();
        }
    }
    GATE_UNLOCK();
    return x[2] && __arch_copy_to_user((void *)x[2], &old, sizeof old) ? -14 : 0;
}

static void reset_dispositions(void) {
    GATE_LOCK();
    posix_timer_reset();
    sigtramp = 0;
    for (unsigned i = 0; i < 64; ++i)
        dispositions[i] = (struct guest_action){.handler = dispositions[i].handler == 1};
    GATE_UNLOCK();
}

static void proc_comm_retire(unsigned slot);
static void signal_thread(int tid, uint64_t mask, int live) {
    GATE_LOCK();
    signal_set_live(fl_thread_slot(tid, pid), live);
    if (atomic_load(&signal_kill_pending))
        terminate_guest_locked(9);
    if (!live) {
        fl_guest_affinity_seed(tid, 0);
        unsigned slot = fl_thread_slot(tid, pid);
#ifdef FL_CORE_IMAGES
        // PAL TLS drops donations; clear this reference before TID reuse.
        guest_qos_tasks[slot] = (struct fl_qos_task){0};
#endif
        // Covers normal thread exit, filter termination and guest faults.
        if (jitfort_thread_exit(slot))
            terminate_guest_locked(9);
        robust_release(slot);
        futex_pi_exit(tid);
        itimer_thread_exit(slot);
        proc_comm_retire(slot);
        posix_timer_thread_exit(slot);
        parent_death_signal[slot] = 0;
        signals[slot].waiting = 0;
        signals[slot].interruptible = 0;
        for (unsigned i = 0; i < 64; i++)
            if (signals[slot].count[i])
                drop_values(slot, i, 1);
        signals[slot].queued = 0;
        memset(signals[slot].count, 0, sizeof signals[slot].count);
        fl_signalfd_refresh();
    }
    signals[fl_thread_slot(tid, pid)].mask = mask;
    uint64_t pending = signals[fl_thread_slot(tid, pid)].queued | shared_signals.pending;
    // A blocked default-fatal signal takes effect when unblocked. Use the
    // same disposition check as immediate delivery, including SIGPIPE.
    unsigned fatal = 0;
    for (uint64_t ready = live ? pending & ~mask : 0; ready; ready &= ready - 1) {
        unsigned sig = (unsigned)__builtin_ctzll(ready) + 1;
        if (default_termination(sig)) {
            fatal = sig;
            break;
        }
    }
    GATE_UNLOCK();
    if (fatal)
        terminate_guest(fatal);
}
static long send_thread_signal(int group, int target, unsigned sig) {
    if (group <= 0 || target <= 0)
        return -22;
    if (group != pid || target >= FL_TID_LIMIT)
        return -3;
    if (sig > 64)
        return -22;
    struct signal_state *s = &signals[fl_thread_slot(target, pid)];
    GATE_LOCK();
    long result = 0;
    int fatal = 0;
    if (!s->live)
        result = -3;
    else if (sig) {
        uint64_t bit = 1UL << (sig - 1);
        if (default_termination(sig) && (sig == 9 || !((s->mask | s->waiting) & bit))) {
            fatal = 1;
            trace_fatal_signal(sig, pid, cred.ruid, "thread", target);
        } else if (dispositions[sig - 1].handler == 1)
            result = 0;
        else if (!dispositions[sig - 1].handler && !((s->mask | s->waiting) & bit) &&
                 (sig == 17 || sig == 18 || sig == 23 || sig == 28))
            result = 0;
        else if (s->count[sig - 1] == 65535)
            result = -11;
        else {
            // do_tkill records current_uid() when sent. Standard signals
            // keep the first sender. Only a changed UID in an RT queue
            // needs an additional entry in the bounded siginfo pool.
            if (!(s->queued & bit))
                s->sender_uid[sig - 1] = cred.ruid;
            else if (sig >= 32 && s->sender_uid[sig - 1] != cred.ruid) {
                result = queue_value(s - signals, sig - 1, s->count[sig - 1], 0);
                if (result) {
                    GATE_UNLOCK();
                    return result;
                }
                values[value_count - 1].tkill = 1;
            }
            if (sig >= 32 || !(s->queued & bit))
                s->count[sig - 1]++;
            s->queued |= bit;
            fl_signalfd_refresh();
            atomic_fetch_add(&s->sequence, 1);
            zx_futex_wake(&s->sequence, 1);
            if (!(s->mask & bit))
                signal_kick_running(s - signals);
        }
    }
    GATE_UNLOCK();
    if (fatal)
        terminate_guest(sig);
    return result;
}
#include "signal-wait.inc"
#include "child-events.inc"

unsigned fl_signal_reader(void) {
    return reader_tid ? reader_tid : (unsigned)pid;
}
uint64_t fl_signal_pending(unsigned tid) {
    return shared_signals.pending | signals[fl_thread_slot(tid, pid)].queued;
}
long fl_signal_take(uint64_t mask, uintptr_t dst) {
    struct signal_state *s = &signals[fl_thread_slot(fl_signal_reader(), pid)];
    int shared = !(s->queued & mask);
    uint64_t available = (shared ? shared_signals.pending : s->queued) & mask;
    if (!available)
        return -11;
    unsigned index = __builtin_ctzl(available);
    int native[32];
    signal_info(s, shared, index, native);
    // ARM64 signalfd_siginfo uses a flat layout, unlike siginfo_t.
    uint32_t info[32] = {index + 1, native[1], native[2]};
    switch (signal_layout(index + 1, native[2])) {
    case SQ_TIMER:
        info[6] = native[4];
        info[8] = native[5];
        info[11] = native[6];
        memcpy(info + 12, native + 6, 8);
        break;
    case SQ_POLL:
        info[7] = native[4];
        info[5] = native[6];
        break;
    case SQ_FAULT:
        memcpy(info + 18, native + 4, 8);
        if (index == 6 && (native[2] == 4 || native[2] == 5))
            info[20] = (uint16_t)native[6];
        break;
    case SQ_SYS:
        info[21] = native[6];
        memcpy(info + 22, native + 4, 8);
        info[24] = native[7];
        break;
    case SQ_CHLD:
        info[3] = native[4];
        info[4] = native[5];
        info[10] = native[6];
        memcpy(info + 14, native + 8, 16);
        break;
    case SQ_RT:
    case SQ_SENDER:
        if (shared && native[2] == -6 && shared_signals.code[index] == -6) {
            // Huawei memcheck uses SI_TKILL with a fault address.
            info[3] = shared_signals.sender[index];
            info[4] = shared_signals.uid[index];
            memcpy(info + 18, native + 4, 8);
        } else {
            info[3] = native[4];
            info[4] = native[5];
            if (native[2] < 0) {
                info[11] = native[6];
                memcpy(info + 12, native + 6, 8);
            }
        }
        break;
    }
    if (__arch_copy_to_user((void *)dst, info, sizeof info))
        return -14;
    consume_signal(s, shared, index);
    if (index == 16)
        LOG("FL_CHILD_EVENT parent=%d child=%u code=%d status=%u\n", pid, info[3], info[2], info[10]);
    return sizeof info;
}

// Caller holds gate. A suspended task saves the mask from before
// rt_sigsuspend in its frame but runs its handler with the temporary mask.
#include "poll-signals.inc"

static int dispatch_pending(struct signal_state *s, zx_restricted_state_t *r, struct simd *fp,
                            struct image init, struct image ld, uint64_t saved_mask) {
    int shared = !(s->queued & ~blocked);
    uint64_t available = (shared ? shared_signals.pending : s->queued) & ~blocked;
    int rc = 0;
    int claimed = poll_claim.info[0] != 0;
    if (available || claimed) {
        unsigned index = claimed ? (unsigned)poll_claim.info[0] - 1 : __builtin_ctzl(available);
        struct guest_action a = claimed ? poll_claim.action : dispositions[index];
        if (a.handler > 1) {
            int info[32];
            if (claimed) {
                memcpy(info, poll_claim.info, sizeof info);
                poll_claim.info[0] = 0;
            } else {
                signal_info(s, shared, index, info);
            }
            // Use only signals actually delivered by the guest. Sample
            // each worker at most twice, with a per-process line budget.
            if (index == 37 && s != &signals[fl_thread_slot(pid, pid)] &&
                !strcmp(guest_domain(), "u:r:render_service:s0")) {
                static unsigned total;
                static _Thread_local unsigned samples;
                if (total < 48 && samples < 2) {
                    unsigned tid = fl_signal_reader();
                    ++samples;
                    ++total;
                    char frames[1024] = {0};
                    int rc = collect_frames(tid, r, frames, sizeof frames);
                    LOG("FL_RENDER_WORK pid=%d tid=%u n=%u unwind=%d ms=%ld\n", pid, tid, samples, rc,
                        (long)(zx_clock_get_monotonic() / 1000000));
                    for (char *p = frames, *end; (end = strchr(p, '\n')); p = end + 1) {
                        *end = 0;
                        LOG("FL_RENDER_WORK_FRAME pid=%d tid=%u n=%u %s\n", pid, tid, samples, p);
                    }
                }
            }
            // HiCollie samples the renderer's main thread before SERVICE_BLOCK.
            // The current state still describes the interrupted code, not its handler.
            if (index == 37 && s == &signals[fl_thread_slot(pid, pid)] &&
                !strcmp(guest_domain(), "u:r:render_service:s0")) {
                static unsigned observations;
                unsigned sample = ++observations;
                if (sample <= 2 || !(sample & (sample - 1))) {
                    char frames[1024] = {0};
                    int status = collect_frames(pid, r, frames, sizeof frames);
                    LOG("FL_RENDER_SAMPLE pid=%d n=%u unwind=%d\n", pid, sample, status);
                    for (char *p = frames, *end; (end = strchr(p, '\n')); p = end + 1) {
                        *end = 0;
                        LOG("FL_RENDER_FRAME pid=%d n=%u %s\n", pid, sample, p);
                    }
                }
            }
            rc = build_signal_frame(r, fp, init, ld, a, info, saved_mask);
            if (!rc) {
                s->mask = blocked;
                if (!claimed && (a.flags & 0x80000000u))
                    dispositions[index].handler = 0;
                rc = 1;
            }
        } else if (!a.handler && index != 16 && index != 22 && index != 27 &&
                   (index < 17 || index > 21) && pid > 1) {
            trace_fatal_signal(index + 1, pid, cred.ruid, "pending-default", pid);
            terminate_guest_locked(index + 1);
        }
        if (!claimed && rc >= 0)
            consume_signal(s, shared, index);
    }
    return rc;
}

// The lockless check never consumes a signal. Concurrent waiters must
// recheck the pending bits under gate.
static int deliver_signal(int tid, zx_restricted_state_t *r, struct simd *fp,
                          struct image init, struct image ld) {
    if (atomic_load(&signal_kill_pending))
        terminate_guest(9);
    struct signal_state *s = &signals[fl_thread_slot(tid, pid)];
    if (!poll_restore && !((s->queued | shared_signals.pending) & ~blocked))
        return 0;
    GATE_LOCK();
    uint64_t saved = blocked;
    int masked = poll_restore;
    if (masked) {
        poll_restore = 0;
        s->mask = blocked = poll_temporary;
    }
    int rc;
    do {
        rc = dispatch_pending(s, r, fp, init, ld, saved);
    } while (masked && !rc && ((s->queued | shared_signals.pending) & ~blocked));
    if (masked && rc <= 0)
        s->mask = blocked = saved;
    GATE_UNLOCK();
    return rc;
}

static long suspend_signal(int tid, zx_restricted_state_t *r, struct simd *fp,
                           struct image init, struct image ld) {
    uint64_t mask;
    if (r->x[1] != 8)
        return -22;
    if (__arch_copy_from_user(&mask, (void *)r->x[0], 8))
        return -14;
    struct signal_state *s = &signals[fl_thread_slot(tid, pid)];
    GATE_LOCK();
    uint64_t saved = blocked;
    s->mask = blocked = mask & ~((1UL << 8) | (1UL << 18));
    r->x[0] = (uint64_t)-4;
    int result;
    for (;;) {
        result = dispatch_pending(s, r, fp, init, ld, saved);
        if (result)
            break;
        if ((s->queued | shared_signals.pending) & ~blocked)
            continue;
        s->interruptible = 1;
        int seq = atomic_load(&s->sequence);
        guest_wait_unlock();
        int status = zx_futex_wait(&s->sequence, seq, ZX_HANDLE_INVALID, ZX_TIME_INFINITE);
        guest_wait_lock();
        s->interruptible = 0;
        if (status && status != ZX_ERR_BAD_STATE) {
            result = -4;
            break;
        }
    }
    if (result < 0)
        s->mask = blocked = saved;
    GATE_UNLOCK();
    return result;
}
