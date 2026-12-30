// The supervisor owns the parent ends. No signal endpoint enters the guest
// descriptor table. Thread and shared pending sets are protected by gate.
#include "signal-kill.inc"

static int receive_queue_signal(const struct process_signal *msg, unsigned *fatal, int remote);
static void signal_kick_running(unsigned slot);
static struct {
    _Atomic uint64_t pending;
    unsigned extra[64];
    int status;
    int sender[64];
    unsigned uid[64];
    int code[64];
    uint64_t address[64];
} shared_signals;

static int default_termination(unsigned sig) {
    return pid > 1 && (sig == 9 || ((sig == 13 || sig == 14 || sig == 15 || sig == 26 || sig == 27) &&
                                     !dispositions[sig - 1].handler));
}

static void robust_shutdown_locked(void);
void pty_close_all(void);
void fifo_close_all(void);
static void exit_guest_locked(unsigned sig, long code) {
    sig = signal_commit_exit(sig);
    if (sig)
        fl_bbox_exit(sig);
    robust_shutdown_locked();
    finish_usage();
    fifo_close_all();
    pty_close_all();
    task_zombie();
    if (sig)
        LOG("FL_TERMINATE pid=%d signal=%u\n", pid, sig);
    else
        LOG("FL_EXIT pid=%d code=%ld\n", pid, code);
    zx_process_exit(sig ? FL_SIGNAL_EXIT + sig : code & 255);
}

static void terminate_guest_locked(unsigned sig) {
    exit_guest_locked(sig, 0);
}

static void terminate_guest(unsigned sig) {
    GATE_LOCK();
    terminate_guest_locked(sig);
    GATE_UNLOCK();
}

static void trace_fatal_signal(unsigned sig, int sender, unsigned uid, const char *source,
                               int target) {
    if (fl_dying_sys_dump)
        fl_dying_sys_dump(sig, sender);
    LOG("FL_SIGNAL_FATAL pid=%d signal=%u sender=%d uid=%u source=%s target=%d ms=%ld\n",
        pid, sig, sender, uid, source, target, (long)(zx_clock_get_monotonic() / 1000000));
}

static int receive_signal(const struct process_signal *msg, unsigned *fatal, const char *source) {
    if (msg->target <= 0 || (unsigned)msg->sig > 64 || (unsigned)msg->op > FL_SIGNAL_IGNORED)
        return -22;
    if (msg->target != (msg->op == FL_SIGNAL_GROUP ? pgid : pid))
        return -3;
    if (!signal_permitted(msg))
        return -1;
    unsigned sig = msg->sig;
    if (msg->code && (msg->op != FL_SIGNAL_PID || msg->code != -6 ||
                      (sig != 40 && sig != 44 && sig != 45)))
        return -22;
    if (!sig)
        return msg->op == FL_SIGNAL_IGNORED ? -22 : 0;
    int ignored = dispositions[sig - 1].handler == 1;
    if (msg->op == FL_SIGNAL_IGNORED)
        return ignored;
    uint64_t bit = 1UL << (sig - 1);
    int waiter = -1, unblocked = 0, live = 0;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; i++) {
        if (!signals[i].live)
            continue;
        live++;
        if (signals[i].waiting & bit)
            waiter = i;
        else if (!(signals[i].mask & bit))
            unblocked++;
    }
    if (!live)
        return -3;
    if (default_termination(sig) && (sig == 9 || (waiter < 0 && unblocked))) {
        *fatal = sig;
        trace_fatal_signal(sig, msg->sender, msg->uid, source, msg->target);
        return 0;
    }
    if (waiter < 0 && unblocked && dispositions[sig - 1].handler <= 1) {
        if (ignored || sig == 17 || sig == 18 || sig == 23 || sig == 28)
            return 0;
        // Other default actions and stopped task state are not implemented.
        return -38;
    }
    if (shared_signals.pending & bit)
        return sig >= 32 ? -11 : 0;
    shared_signals.sender[sig - 1] = msg->sender;
    shared_signals.uid[sig - 1] = msg->uid;
    shared_signals.code[sig - 1] = msg->code;
    shared_signals.address[sig - 1] = msg->address;
    shared_signals.pending |= bit;
    fl_signalfd_refresh();
    if (dispositions[sig - 1].handler > 1) {
        static _Atomic unsigned n;
        unsigned c = atomic_fetch_add(&n, 1) + 1;
        if (c <= 64 || !(c & (c - 1)))
            LOG("FL_SIGDELIV pid=%u sig=%u source=%s sender=%u\n", (unsigned)pid, sig,
                source ? source : "?", (unsigned)msg->sender);
    }
    if (waiter < 0 && dispositions[sig - 1].handler > 1)
        for (unsigned i = 1; i < FL_THREAD_SLOTS; i++)
            if (signals[i].interruptible && !(signals[i].mask & bit)) {
                waiter = i;
                break;
            }
    if (waiter >= 0) {
        atomic_fetch_add(&signals[waiter].sequence, 1);
        zx_futex_wake(&signals[waiter].sequence, 1);
    } else if (unblocked && dispositions[sig - 1].handler > 1) {
        for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i)
            if (signals[i].live && !(signals[i].mask & bit)) {
                signal_kick_running(i);
                break;
            }
    }
    return 0;
}

static unsigned current_prctl_slot(void) {
    return fl_thread_slot(reader_tid ? reader_tid : (unsigned)pid, pid);
}

// The parent's channel is held by its supervisor for the child's lifetime.
// A read/transport error alone is not evidence of death. Only a real peer
// close delivers the requested signal, through the ordinary signal queue.
static void signal_parent_close(int parent, unsigned generation) {
    if (parent <= 0 || parent >= FL_PID_LIMIT)
        return;
    GATE_LOCK();
    unsigned fatal = 0;
    unsigned uid = fl_session_generation(parent) == generation ?
                   task_real_uid(parent) : (unsigned)-1;
    for (unsigned i = 1; i < FL_THREAD_SLOTS && !fatal; ++i) {
        if (!signals[i].live || !parent_death_signal[i])
            continue;
        struct process_signal msg = {.op = FL_SIGNAL_PID, .target = pid,
                                     .sig = parent_death_signal[i], .sender = parent,
                                     .uid = uid, .may_kill = 1};
        receive_signal(&msg, &fatal, "parent-death");
    }
    GATE_UNLOCK();
    if (fatal)
        terminate_guest(fatal);
}

#ifdef FL_QOS_ROUTING
#include "qos-remote.inc"
void fl_workspace_handle_counts(unsigned *, unsigned *);
void fl_map_handle_counts(unsigned *, unsigned *);
// A grandchild's process handle belongs to its parent, not PID 1. Publish
// counts from the existing signal server, without copying process handles.
static void sample_runner_handles(zx_time_t now) {
    if (!tasks || pid <= 0 || pid >= FL_PID_LIMIT)
        return;
    zx_info_process_handle_stats_t stats;
    if (zx_object_get_info(zx_process_self(), ZX_INFO_PROCESS_HANDLE_STATS,
                           &stats, sizeof stats, NULL, NULL))
        return;
    unsigned total = 0, sec = now / 1000000000LL;
    for (unsigned j = 0; j < ZX_OBJ_TYPE_UPPER_BOUND; ++j)
        total += stats.handle_count[j];
    if (total >= (1u << 18))
        return;
    tasks->proc[pid].handles = ((uint64_t)fl_session_generation(pid) << 32) |
                               ((sec & 16383u) << 18) | total;
    // Publish /proc counts on every sample, but avoid walking all maps
    // under the process gate for an unchanged low-pressure process.
    static unsigned prev_total, skipped;
    if (total < 4096 && total == prev_total && ++skipped < 4)
        return;
    skipped = 0;
    prev_total = total;
    unsigned v = 0, p = 0, m = 0, r = 0;
    int sampled = gate_trylock();
    if (sampled) {
        fl_workspace_handle_counts(&v, &p);
        fl_map_handle_counts(&m, &r);
        GATE_UNLOCK();
    }
    LOG("FL_CACHE t=%u pid=%d handles=%u vmo=%u sampled=%d params=%u pins=%u private_maps=%u ro_sources=%u\n",
        sec, pid, total, stats.handle_count[ZX_OBJ_TYPE_VMO], sampled, v, p, m, r);
}
#endif
static int serve_parent_signals(zx_handle_t endpoint, int parent, unsigned generation) {
    zx_signals_t seen;
#ifdef FL_QOS_ROUTING
    zx_handle_t qos = 0;
    int attach_rc = hub_qos_attach(pid, fl_session_generation(pid), &qos);
    if (attach_rc)
        LOG("FL_QOS_ATTACH pid=%d rc=%d\n", pid, attach_rc);
    zx_time_t next_sample = 0;
    for (;;) {
        zx_time_t now = zx_clock_get_monotonic();
        if (now >= next_sample) {
            sample_runner_handles(now);
            next_sample = probe_cache_deadline(zx_clock_get_monotonic(), (unsigned)pid);
        }
        zx_wait_item_t items[] = {
            {endpoint, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, 0},
            {qos, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, 0}};
        int wait_rc = zx_object_wait_many(items, qos ? 2 : 1, next_sample);
        if (wait_rc == ZX_ERR_TIMED_OUT)
            continue;
        if (wait_rc)
            break;
        if (!(items[0].pending & ZX_CHANNEL_READABLE)) {
            if (items[0].pending & ZX_CHANNEL_PEER_CLOSED)
                break;
            if (items[1].pending & ZX_CHANNEL_READABLE)
                qos_receive(qos);
            else if (items[1].pending & ZX_CHANNEL_PEER_CLOSED) {
                zx_handle_close(qos);
                qos = 0;
            }
            continue;
        }
#else
    while (!zx_object_wait_one(endpoint, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                               ZX_TIME_INFINITE, &seen) && (seen & ZX_CHANNEL_READABLE)) {
#endif
        struct process_signal msg;
        uint32_t len = 0;
        if (zx_channel_read(endpoint, 0, &msg, NULL, sizeof msg, 0, &len, NULL) || len != sizeof msg)
            break;
        zx_time_t received = zx_clock_get_monotonic();
        if (direct_kill(&msg)) {
            int result;
            int rc = reply_direct_kill(endpoint, &msg, &result);
            if (!result) {
                zx_time_t replied = zx_clock_get_monotonic();
                trace_fatal_signal(9, msg.sender, msg.uid, "remote-pid", msg.target);
                GATE_LOCK();
                zx_time_t acquired = zx_clock_get_monotonic();
                if (acquired - received >= 100000000)
                    LOG("FL_SIGNAL_EXIT_SLOW pid=%d sender=%d signal=9 ack_us=%ld cleanup_wait_us=%ld write_rc=%d\n",
                        pid, msg.sender, (long)((replied - received) / 1000),
                        (long)((acquired - replied) / 1000), rc);
                terminate_guest_locked(9);
            }
            if (rc)
                break;
            continue;
        }
        GATE_LOCK();
        zx_time_t acquired = zx_clock_get_monotonic();
        unsigned fatal = 0;
        int result = msg.queue_tid ? receive_queue_signal(&msg, &fatal, 1) :
            receive_signal(&msg, &fatal, msg.op == FL_SIGNAL_GROUP ? "remote-group" : "remote-pid");
        GATE_UNLOCK();
        zx_time_t handled = zx_clock_get_monotonic();
        uint32_t reply[] = {msg.txid, (uint32_t)result};
        int rc = zx_channel_write(endpoint, 0, reply, sizeof reply, NULL, 0);
        zx_time_t replied = zx_clock_get_monotonic();
        // Measure only receiver work. Log after replying so diagnostics never
        // consume the caller's one-second deadline or hold the guest gate.
        if (replied - received >= 100000000)
            LOG("FL_SIGNAL_SLOW pid=%d sender=%d signal=%d target=%d txid=%u "
                "gate_us=%ld handle_us=%ld reply_us=%ld result=%d write_rc=%d\n",
                pid, msg.sender, msg.sig, msg.target, msg.txid,
                (long)((acquired - received) / 1000), (long)((handled - acquired) / 1000),
                (long)((replied - handled) / 1000), result, rc);
        if (fatal)
            terminate_guest(fatal);
        if (rc)
            break;
    }
#ifdef FL_QOS_ROUTING
    if (qos)
        zx_handle_close(qos);
#endif
    if (!zx_object_wait_one(endpoint, ZX_CHANNEL_PEER_CLOSED, 0, &seen) &&
        (seen & ZX_CHANNEL_PEER_CLOSED))
        signal_parent_close(parent, generation);
    zx_handle_close(endpoint);
    return 0;
}

static int signal_server(void *arg) {
    int parent = fl_session_parent();
    return serve_parent_signals((uintptr_t)arg, parent, fl_session_generation(parent));
}

static int remote_signal(zx_handle_t endpoint, struct process_signal *msg, zx_time_t deadline) {
    if (!endpoint)
        return -3;
    int reply[2];
    uint32_t len, handles;
    zx_channel_call_args_t args = {.wr_bytes = msg, .wr_num_bytes = sizeof *msg,
                                   .rd_bytes = reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(endpoint, 0, deadline, &args, &len, &handles);
    if (rc)
        return rc == ZX_ERR_PEER_CLOSED ? -3 : -5;
    return len == sizeof reply ? reply[1] : -5;
}

static int route_signal_info(enum fl_signal_op op, int target, int sig, int code, uint64_t address) {
    if (target <= 0)
        return -22;
    // TTY callbacks can enter synchronously from an ioctl under the
    // guest gate. Preserve the caller's critical section in that case.
    // Other callers may drop their own acquisition for bounded RPCs.
    int borrowed = gate_owned_here;
    if (!borrowed) {
        if (code) {
            if (!gate_trylock()) return -11;
        } else {
            GATE_LOCK();
        }
    }
    struct process_signal msg = {.op = op, .target = target, .sig = sig, .sender = pid,
                                 .uid = cred.ruid, .euid = cred.uid, .session = session_id,
                                 .may_kill = !!(cred.effective & (1UL << 5)), .code = code,
                                 .address = address};
    unsigned fatal = 0;
    int result = receive_signal(&msg, &fatal, op == FL_SIGNAL_GROUP ? "local-group" : "local-pid");
    // Signal pending accounting keeps its original order above. Duplicated
    // channel references own their lifetime across unlocked RPCs and let
    // wait4 reap concurrently without closing the handle under zx_channel_call.
    zx_time_t deadline = zx_deadline_after(1000000000);
    if (target < FL_PID_LIMIT && op != FL_SIGNAL_GROUP && target != pid) {
        zx_handle_t copy = 0;
        if (signal_clients[target] &&
            !zx_handle_duplicate(signal_clients[target], ZX_RIGHT_SAME_RIGHTS, &copy)) {
            if (!borrowed) GATE_UNLOCK();
            result = remote_signal(copy, &msg, deadline);
            zx_handle_close(copy);
            if (!borrowed) GATE_LOCK();
        } else {
            // Non-duplicable handle fallback: keep the legacy gated call.
            result = remote_signal(signal_clients[target], &msg, deadline);
        }
    } else if (target < FL_PID_LIMIT && op == FL_SIGNAL_GROUP) {
        int cursor = 2;
        for (;;) {
            zx_handle_t copies[32];
            unsigned count = 0;
            int next = FL_PID_LIMIT, stop = 0;
            for (int i = next_child(cursor); i < FL_PID_LIMIT; i = next_child(i + 1)) {
                if (count == 32) {
                    next = i;
                    break;
                }
                cursor = i + 1;
                zx_handle_t endpoint = signal_clients[i];
                if (!endpoint)
                    continue;
                zx_handle_t copy = 0;
                if (zx_handle_duplicate(endpoint, ZX_RIGHT_SAME_RIGHTS, &copy)) {
                    int rc = remote_signal(endpoint, &msg, deadline);
                    if (!rc || result == -3)
                        result = rc;
                    if (zx_clock_get_monotonic() >= deadline) {
                        stop = 1;
                        next = FL_PID_LIMIT;
                        break;
                    }
                } else {
                    copies[count++] = copy;
                }
            }
            if (!borrowed) GATE_UNLOCK();
            for (unsigned j = 0; j < count; ++j) {
                int rc = 0;
                if (!stop) {
                    rc = remote_signal(copies[j], &msg, deadline);
                    if (!rc || result == -3)
                        result = rc;
                    if (zx_clock_get_monotonic() >= deadline)
                        stop = 1;
                }
                zx_handle_close(copies[j]);
            }
            if (!borrowed) GATE_LOCK();
            if (stop || next == FL_PID_LIMIT || zx_clock_get_monotonic() >= deadline)
                break;
            cursor = next;
        }
    }
    if (!borrowed) GATE_UNLOCK();
    if (fatal) {
        if (borrowed) terminate_guest_locked(fatal);
        else terminate_guest(fatal);
    }
    return result;
}

static int route_process_signal(enum fl_signal_op op, int target, int sig) {
    return route_signal_info(op, target, sig, 0, 0);
}

static int route_memcheck_signal(int target, const struct fl_memcheck_info *info) {
    return route_signal_info(FL_SIGNAL_PID, target, info->signo, info->code, info->address);
}
