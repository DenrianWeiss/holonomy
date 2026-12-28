// SPDX-License-Identifier: GPL-2.0-only
struct process_signal {
    unsigned txid;
    int op, target, sig, sender;
    unsigned uid, euid, may_kill;
    int session;
    int code;
    uint64_t address;
    // Linux ARM64 kernel_siginfo is 48 bytes. The user expansion is zero.
    int queue_tid; // 0 for a normal request, -1 process queue, >0 thread queue
    int user_info[12];
};

// Linux 6.6 kernel/signal.c kill_ok_by_cred and check_kill_permission.
// The supervisor supplies these fields. The receiver's effective uid is
// deliberately excluded, even for a signal-0 permission probe.
static int signal_permitted(const struct process_signal *msg) {
    return msg->sender == pid || msg->may_kill ||
           msg->uid == cred.ruid || msg->uid == cred.suid ||
           msg->euid == cred.ruid || msg->euid == cred.suid ||
           (msg->sig == 18 && msg->session > 0 && msg->session == session_id);
}

// Linux complete_signal marks a group exit before waking the target.
// Only an ordinary process-directed SIGKILL has no mask, handler, queue,
// group membership or mutable thread target to resolve. Keep everything
// else on the serialized path. The channel pins one supervisor/child pair.
static _Atomic int signal_kill_pending;
static int signal_exiting;

static int direct_kill(const struct process_signal *msg) {
    return pid > 1 && msg->op == FL_SIGNAL_PID && msg->target == pid &&
           msg->sig == 9 && !msg->queue_tid && !msg->code;
}

// Called under signal_exit_lock. Keep that lock until the channel write
// completes, so a competing exit cannot discard the acknowledgement.
static int accept_direct_kill(const struct process_signal *msg) {
    if (signal_exiting)
        return -3;
    if (!signal_permitted(msg))
        return -1;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i)
        if (signals[i].live) {
            atomic_store(&signal_kill_pending, 1);
            return 0;
        }
    return -3;
}

static int reply_direct_kill(zx_handle_t endpoint, const struct process_signal *msg, int *result) {
    pthread_mutex_lock(&signal_exit_lock);
    *result = accept_direct_kill(msg);
    uint32_t reply[] = {msg->txid, (uint32_t)*result};
    int rc = zx_channel_write(endpoint, 0, reply, sizeof reply, NULL, 0);
    pthread_mutex_unlock(&signal_exit_lock);
    return rc;
}

// Both writers hold gate, as do ordinary readers. The second lock
// serializes thread retirement and publication with direct SIGKILL.
static void signal_set_live(unsigned slot, int live) {
    pthread_mutex_lock(&signal_exit_lock);
    signals[slot].live = live;
    pthread_mutex_unlock(&signal_exit_lock);
}

static unsigned signal_commit_exit(unsigned sig) {
    pthread_mutex_lock(&signal_exit_lock);
    signal_exiting = 1;
    if (atomic_load(&signal_kill_pending))
        sig = 9;
    pthread_mutex_unlock(&signal_exit_lock);
    return sig;
}
