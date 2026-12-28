// SPDX-License-Identifier: GPL-2.0-only
// Per-VM supervisor limit on outstanding SI_QUEUE payloads. Standard signals
// coalesce. A position counts preceding entries of the same target and signo,
// including tgkill entries that have no payload. All accesses hold gate.
static struct queued_value {
    unsigned slot, index, position, uid;
    uint64_t value;
    unsigned timer, overrun, tkill;
    int user_info[12];
} values[128];
static unsigned value_count;

static int queue_value(unsigned slot, unsigned index, unsigned position, uint64_t value) {
    if (value_count == sizeof values / sizeof *values)
        return -11;
    values[value_count++] = (struct queued_value){.slot = slot, .index = index,
        .position = position, .uid = cred.ruid, .value = value};
    return 0;
}

static void drop_values(unsigned slot, unsigned index, int all) {
    unsigned n = 0;
    for (unsigned i = 0; i < value_count; i++) {
        struct queued_value v = values[i];
        if (v.slot == slot && v.index == index) {
            if (all || !v.position) {
                if (v.timer && !all)
                    posix_timer_dequeued(v.timer, v.overrun);
                continue;
            }
            v.position--;
        }
        values[n++] = v;
    }
    value_count = n;
}

static void signal_info(struct signal_state *s, int shared, unsigned index, int info[32]) {
    memset(info, 0, 128);
    info[0] = index + 1;
    info[2] = shared ? shared_signals.code[index] : -6;
    info[4] = shared ? shared_signals.sender[index] : pid;
    info[5] = shared ? shared_signals.uid[index] : s->sender_uid[index];
    if (shared && info[2] == -6)
        memcpy(info + 4, &shared_signals.address[index], 8);
    if (shared && index == 16 && info[2] > 0)
        info[6] = shared_signals.status;
    unsigned slot = shared ? 0 : (unsigned)(s - signals);
    for (unsigned i = 0; i < value_count; ++i) {
        if (values[i].slot == slot && values[i].index == index && !values[i].position) {
            if (values[i].user_info[0]) {
                memcpy(info, values[i].user_info, sizeof values[i].user_info);
                break;
            }
            if (values[i].timer) {
                info[2] = -2; // SI_TIMER
                info[4] = values[i].timer - 1;
                info[5] = values[i].overrun;
            } else {
                info[2] = values[i].tkill ? -6 : -1;
                info[4] = pid;
                info[5] = values[i].uid;
            }
            memcpy(info + 6, &values[i].value, 8);
            break;
        }
    }
}

static void consume_signal(struct signal_state *s, int shared, unsigned index) {
    drop_values(shared ? 0 : (unsigned)(s - signals), index, 0);
    if (shared) {
        if (index == 13)
            itimer_consumed();
        if (shared_signals.extra[index])
            --shared_signals.extra[index];
        else
            shared_signals.pending &= ~(1UL << index);
    } else if (!--s->count[index]) {
        s->queued &= ~(1UL << index);
    }
    fl_signalfd_refresh();
}

// ARM64 Linux 6.6 kernel/signal.c known_siginfo_layout and siginfo_layout.
// Positive codes are per-signal. Other positive codes up to NSIGPOLL have
// the poll layout only for signals without a dedicated layout.
static int signal_code_limit(unsigned sig) {
    switch (sig) {
    case 4: return 11; // SIGILL
    case 5: return 6;  // SIGTRAP
    case 7: return 5;  // SIGBUS
    case 8: return 15; // SIGFPE
    case 11: return 10; // SIGSEGV
    case 31: return 2; // SIGSYS
    default: return 6; // SIGCHLD, SIGPOLL and fallback
    }
}
enum sig_payload { SQ_SENDER, SQ_RT, SQ_TIMER, SQ_POLL, SQ_CHLD, SQ_FAULT, SQ_SYS };
static enum sig_payload signal_layout(unsigned sig, int code) {
    if (code == -2)
        return SQ_TIMER;
    if (code == -5)
        return SQ_POLL;
    if (code < 0)
        return SQ_RT;
    if (!code || code >= 128)
        return SQ_SENDER;
    if (code <= signal_code_limit(sig)) {
        switch (sig) {
        case 4: case 5: case 7: case 8: case 11: return SQ_FAULT;
        case 17: return SQ_CHLD;
        case 31: return SQ_SYS;
        }
    }
    return code <= 6 ? SQ_POLL : SQ_SENDER;
}

// __copy_siginfo_from_user replaces si_signo. Known layouts only need the
// kernel prefix. For unknown extensions Linux rejects a nonzero tail.
static int copy_signal_payload(struct process_signal *msg, uintptr_t ptr, int check_signo) {
    if (__arch_copy_from_user(msg->user_info, (void *)ptr, sizeof msg->user_info))
        return -14;
    if (check_signo && msg->user_info[0] != msg->sig)
        return -22;
    msg->user_info[0] = msg->sig;
    int code = msg->user_info[2];
    if ((code >= -7 && code <= signal_code_limit(msg->sig)) || code == -60 || code == 128)
        return 0;
    unsigned char extra[128 - sizeof msg->user_info];
    if (__arch_copy_from_user(extra, (void *)(ptr + sizeof msg->user_info), sizeof extra))
        return -14;
    for (unsigned i = 0; i < sizeof extra; ++i)
        if (extra[i])
            return -7;
    return 0;
}

// Caller holds gate. Keep the channel-supplied identity separate from the
// userspace payload. An SI_TIMER payload never references a PAL timer.
static int receive_queue_signal(const struct process_signal *msg, unsigned *fatal, int remote) {
    unsigned sig = msg->sig;
    int thread = msg->queue_tid > 0, code = msg->user_info[2];
    if (msg->op != FL_SIGNAL_PID || msg->target != pid || msg->queue_tid < -1 ||
        !msg->queue_tid || msg->code || msg->user_info[0] != msg->sig)
        return -22;
    if (remote && (code >= 0 || code == -6))
        return -1;
    unsigned slot = thread ? fl_thread_slot(msg->queue_tid, pid) : 0;
    struct signal_state *s = &signals[slot];
    if (thread && (!slot || !s->live))
        return -3;
    if (sig > 64)
        return -22;
    if (!signal_permitted(msg))
        return -1;
    if (!sig)
        return 0;
    unsigned index = sig - 1;
    uint64_t bit = 1UL << index;
    unsigned count = thread ? s->count[index] :
                     (shared_signals.pending & bit) ? 1u + shared_signals.extra[index] : 0;
    if (thread && default_termination(sig) && (sig == 9 || !((s->waiting | s->mask) & bit))) {
        *fatal = sig;
        trace_fatal_signal(sig, msg->sender, msg->uid, "thread-queue", msg->queue_tid);
        return 0;
    }
    if (thread && dispositions[index].handler == 1)
        return 0;
    if (thread && !dispositions[index].handler && !((s->waiting | s->mask) & bit) &&
        (sig == 17 || sig == 18 || sig == 23 || sig == 28))
        return 0;
    if (count && sig < 32)
        return 0;
    if (!thread && sig == 9)
        return receive_signal(msg, fatal, "queue");
    if (count == 65535 || queue_value(slot, index, count, 0))
        return -11;
    int *info = values[value_count - 1].user_info;
    memcpy(info, msg->user_info, sizeof msg->user_info);
    enum sig_payload layout = signal_layout(sig, code);
    if (layout == SQ_SENDER || layout == SQ_RT || layout == SQ_CHLD) {
        info[4] = msg->sender;
        info[5] = msg->uid;
    }
    if (!thread && !count) {
        int rc = receive_signal(msg, fatal, "queue");
        if (!(shared_signals.pending & bit))
            --value_count;
        return rc;
    }
    if (thread) {
#ifdef FL_BBOX_SIGNAL_PROBE
        if (sig == 38)
            bbox_trace_probe(slot, msg->queue_tid, "signal");
#endif
        ++s->count[index];
        s->queued |= bit;
        atomic_fetch_add(&s->sequence, 1);
        zx_futex_wake(&s->sequence, 1);
        if (!(s->mask & bit))
            signal_kick_running(slot);
        fl_signalfd_refresh();
    } else {
        ++shared_signals.extra[index];
    }
    return 0;
}

static long guest_queue_signal(uint64_t *x, int thread) {
    int group = x[0], target = thread ? (int)x[1] : group;
    int caller = reader_tid ? (int)reader_tid : pid;
    struct process_signal msg = {.op = FL_SIGNAL_PID, .target = group,
        .sig = (int)x[thread ? 2 : 1], .sender = pid, .queue_tid = thread ? target : -1};
    int rc = copy_signal_payload(&msg, x[thread ? 3 : 2], 0);
    if (rc)
        return rc;
    if (thread && (target <= 0 || group <= 0))
        return -22;
    GATE_LOCK();
    unsigned fatal = 0;
    msg.uid = cred.ruid;
    msg.euid = cred.uid;
    msg.session = session_id;
    msg.may_kill = !!(cred.effective & (1UL << 5));
    // Huawei do_rt_{tg,}sigqueueinfo checks task_pid_vnr(current), not
    // the sender TGID. TID slots may overlap across PAL address spaces.
    if (!thread && group >= FL_PID_LIMIT && group < FL_TID_LIMIT &&
        signals[fl_thread_slot(group, pid)].live)
        msg.target = pid;
    int code = msg.user_info[2];
    // rt_sigqueueinfo permits any thread of the target process; only
    // rt_tgsigqueueinfo requires the calling TID itself (Linux signal.c).
    int self_sender = msg.target == pid && (!thread || caller == target);
    if ((code >= 0 || code == -6) && !self_sender)
        rc = -1;
    else if (msg.target == pid)
        rc = receive_queue_signal(&msg, &fatal, 0);
    else if (group > 0 && group < FL_PID_LIMIT)
        rc = remote_signal(signal_clients[group], &msg, zx_deadline_after(1000000000));
    else
        rc = -3;
    static unsigned samples, dfx_samples;
    unsigned n = ++samples;
    int emit = n <= 10 || !(n & (n - 1));
    unsigned shown = n;
    if (msg.sig == 41 || msg.sig == 42) {
        unsigned s = ++dfx_samples;
        if (s <= 64 || !(s & (s - 1))) {
            emit = 1;
            shown = s;
        }
    }
    if (emit) {
#ifdef main
        // Boot-test TUs rename main and pass short stack arrays to guest_queue_signal.
        uintptr_t pc = 0, lr = 0;
#else
        // x is zx_restricted_state_t.x: x30 is LR and pc follows x[30] and sp.
        uintptr_t pc = ((const zx_restricted_state_t *)x)->pc & 0x00ffffffffffffffUL;
        uintptr_t lr = x[30] & 0x00ffffffffffffffUL;
#endif
        LOG("FL_SIGQUEUE pid=%d tid=%d group=%d target=%d thread=%d sig=%d code=%d rc=%d samples=%u pc=%lx lr=%lx\n",
            pid, caller, group, target, thread, msg.sig, code, rc, shown, pc, lr);
    }
    GATE_UNLOCK();
    if (fatal)
        terminate_guest(fatal);
    return rc;
}
