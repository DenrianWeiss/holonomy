// SPDX-License-Identifier: GPL-2.0-only
// Huawei Linux 6.6 kernel/{pid,fork,signal}.c and Starnix sys_pidfd_open:
// bind to the thread group, not a mutable PID slot. Called from the syscall
// dispatcher without gate. Never resolve a guest PID as a Zircon handle.
static long guest_pidfd_open(int target, unsigned flags) {
    if (target <= 0 || (flags & ~0x800u))
        return -22;
    lock_guest();
    int result;
    if (target >= FL_PID_LIMIT) {
        result = target < FL_TID_LIMIT && signals[fl_thread_slot(target, pid)].live ? -22 : -3;
    } else {
        struct guest_pidfd_ref ref = {target, fl_session_generation(target)};
        zx_handle_t process = target == pid ? zx_process_self() : atomic_load(&children[target]);
        int sid, group;
        if (!ref.generation || fl_session_query(target, &sid, &group))
            result = -3;
        else if (!process)
            result = -95; // No supervisor channel for unrelated guest processes.
        else
            result = guest_pidfd_install(ref, process, flags);
    }
    static unsigned samples;
    if (++samples <= 8 || !(samples & (samples - 1)))
        LOG("FL_PIDFD_OPEN pid=%d target=%d nonblock=%u rc=%d samples=%u\n",
            pid, target, !!flags, result, samples);
    unlock_guest();
    return result;
}

static long guest_pidfd_send_signal(int fd, int sig, uintptr_t info, unsigned flags) {
    if (flags)
        return -22;
    lock_guest();
    struct guest_pidfd_ref ref;
    unsigned ignored, fatal = 0;
    int rc = guest_pidfd_get(fd, &ref, &ignored);
    if (rc)
        goto done;
    struct process_signal msg = {.op = FL_SIGNAL_PID, .target = ref.target,
        .sig = sig, .sender = pid, .uid = cred.ruid, .euid = cred.uid,
        .may_kill = !!(cred.effective & (1UL << 5)), .session = session_id};
    if (info) {
        msg.queue_tid = -1;
        rc = copy_signal_payload(&msg, info, 1);
        if (rc)
            goto done;
        int code = msg.user_info[2];
        int caller = reader_tid ? (int)reader_tid : pid;
        if ((code >= 0 || code == -6) && caller != ref.target) {
            rc = -1;
            goto done;
        }
    }
    // Reap, clone and signal channel replacement all hold the same gate.
    // Recheck the generation before using the endpoint, including signal 0.
    if ((unsigned)sig > 64)
        rc = -22;
    else if (fl_session_generation(ref.target) != ref.generation)
        rc = -3;
    else if (ref.target == pid)
        rc = info ? receive_queue_signal(&msg, &fatal, 0) : receive_signal(&msg, &fatal, "pidfd");
    else if (!children[ref.target])
        rc = -3;
    else
        rc = remote_signal(signal_clients[ref.target], &msg, zx_deadline_after(1000000000));
done:
    unlock_guest();
    if (fatal)
        terminate_guest(fatal);
    return rc;
}
