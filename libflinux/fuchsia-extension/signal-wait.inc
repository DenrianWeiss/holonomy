static int caught_signal(struct signal_state *s) {
    uint64_t pending = (s->queued | shared_signals.pending) & ~s->mask;
    while (pending) {
        unsigned index = __builtin_ctzl(pending);
        if (dispositions[index].handler > 1)
            return 1;
        pending &= pending - 1;
    }
    return 0;
}

static long wait_signal(int tid, uint64_t *x) {
    uint64_t mask;
    if (x[3] != 8)
        return -22;
    if (__arch_copy_from_user(&mask, (void *)x[0], 8))
        return -14;
    mask &= ~((1UL << 8) | (1UL << 18));
    int64_t deadline = ZX_TIME_INFINITE;
    if (x[2]) {
        struct fl_timespec timeout;
        if (__arch_copy_from_user(&timeout, (void *)x[2], sizeof timeout))
            return -14;
        if (timeout.sec < 0 || timeout.nsec < 0 ||
            timeout.nsec >= 1000000000)
            return -22;
        if (!timeout.sec && !timeout.nsec)
            deadline = 0;
        else if (timeout.sec <= (INT64_MAX - timeout.nsec) / 1000000000)
            deadline = zx_deadline_after(timeout.sec * 1000000000 + timeout.nsec);
    }
    struct signal_state *s = &signals[fl_thread_slot(tid, pid)];
    GATE_LOCK();
    s->waiting = mask;
    long rc = 0;
    while (!((s->queued | shared_signals.pending) & mask)) {
        if (!deadline) {
            rc = -11;
            break;
        }
        if (caught_signal(s)) {
            rc = -4;
            break;
        }
        s->interruptible = 1;
        int seq = atomic_load(&s->sequence);
        guest_wait_unlock();
        int status = zx_futex_wait(&s->sequence, seq, ZX_HANDLE_INVALID, deadline);
        guest_wait_lock();
        s->interruptible = 0;
        if ((s->queued | shared_signals.pending) & mask)
            break;
        if (status && status != ZX_ERR_BAD_STATE) {
            rc = status == ZX_ERR_TIMED_OUT ? -11 : -4;
            break;
        }
    }
    s->waiting = 0;
    if (!rc) {
        int shared = !(s->queued & mask);
        int index = __builtin_ctzl((shared ? shared_signals.pending : s->queued) & mask);
        rc = index + 1;
        int info[32];
        signal_info(s, shared, index, info);
        consume_signal(s, shared, index);
        if (x[1] && __arch_copy_to_user((void *)x[1], info, sizeof info))
            rc = -14;
    }
    GATE_UNLOCK();
    return rc;
}
