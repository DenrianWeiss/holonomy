// SPDX-License-Identifier: GPL-2.0-only
// Subset of Huawei 6.6 fs/proc/array.c for the current guest. Read under
// gate. Never expose the supervisor's credentials, PID, signals or handles.
static void proc_task_comm(unsigned slot, char comm[16]);
static long guest_task_status_tid(unsigned tid, void *out, size_t count, size_t offset) {
    unsigned slot = fl_thread_slot(tid, pid);
    if (!slot)
        return -3;
    char comm[16], groups[1536] = {0};
    proc_task_comm(slot, comm);
    for (size_t i = 0; comm[i]; ++i)
        if (comm[i] == '\n' || comm[i] == '\r')
            comm[i] = '?';
    size_t used = 0;
    for (unsigned i = 0; i < cred.count; ++i) {
        int n = snprintf(groups + used, sizeof groups - used, "%u ", cred.groups[i]);
        if (n < 0 || (size_t)n >= sizeof groups - used)
            return -75;
        used += n;
    }
    unsigned threads = 0, nnp = 0, mode = 0, depth = 0;
    uint64_t ignore = 0, caught = 0;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i)
        threads += !!signals[i].live;
    for (unsigned i = 0; i < 64; ++i) {
        if (dispositions[i].handler == 1)
            ignore |= 1UL << i;
        if (dispositions[i].handler > 1)
            caught |= 1UL << i;
    }
    // The leader may have different filters from the calling worker.
    filter_lock();
    struct filter_task *task = &filter_tasks[slot];
    if (task->tid == (int)tid) {
        nnp = task->nnp;
        struct filter_node *head = task->head;
        mode = !head ? 0 : head == &strict_policy ? 1 : 2;
        if (mode == 2)
            for (; head; head = head->prev)
                ++depth;
    }
    mtx_unlock(&filter_mutex);
    char buf[3072];
    int n = snprintf(buf, sizeof buf,
        "Name:\t%s\nUmask:\t%04o\nTgid:\t%d\nPid:\t%u\nPPid:\t%d\n"
        "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\nGroups:\t%s\n"
        "Threads:\t%u\nSigPnd:\t%016lx\nShdPnd:\t%016lx\nSigBlk:\t%016lx\n"
        "SigIgn:\t%016lx\nSigCgt:\t%016lx\nCapInh:\t%016lx\nCapPrm:\t%016lx\n"
        "CapEff:\t%016lx\nCapBnd:\t%016lx\nCapAmb:\t%016lx\n"
        "NoNewPrivs:\t%u\nSeccomp:\t%u\nSeccomp_filters:\t%u\n",
        comm, cred.creation_mask, pid, tid, fl_session_parent(),
        cred.ruid, cred.uid, cred.suid, cred.uid, cred.rgid, cred.gid, cred.sgid, cred.gid,
        groups, threads, atomic_load(&signals[slot].queued), atomic_load(&shared_signals.pending),
        signals[slot].mask, ignore, caught, cred.inheritable, cred.allowed, cred.effective,
        cred.bounding, cred.ambient, nnp, mode, depth);
    if (n < 0 || (size_t)n >= sizeof buf)
        return -75;
    if (pidns_root) {
        int more = snprintf(buf + n, sizeof buf - n, "NStgid:\t%d\t%d\nNSpid:\t%u\t%d\n",
                            pid, fl_pidns_inner(pid), tid, fl_pidns_inner((int)tid));
        if (more < 0 || (size_t)more >= sizeof buf - n)
            return -75;
        n += more;
    }
    if (offset >= (size_t)n)
        return 0;
    if (count > (size_t)n - offset)
        count = (size_t)n - offset;
    memcpy(out, buf + offset, count);
    return (long)count;
}

long guest_task_status(int per_thread, void *out, size_t count, size_t offset) {
    return guest_task_status_tid(per_thread ? fl_signal_reader() : (unsigned)pid,
                                 out, count, offset);
}

int guest_is_limits_path(const char *name) {
    if (!strcmp(name, "thread-self/limits"))
        return 1;
    unsigned target = pid;
    if (!strncmp(name, "self/", 5))
        name += 4;
    else
        target = proc_task_number(&name);
    if (!target || (target != (unsigned)pid && !live_tid(target)))
        return 0;
    if (!strncmp(name, "/task/", 6)) {
        name += 6;
        target = proc_task_number(&name);
        if (!target || (target != (unsigned)pid && !live_tid(target)))
            return 0;
    }
    return !strcmp(name, "/limits");
}

// Huawei Linux 6.6 fs/proc/base.c proc_pid_limits(). Call under gate.
long guest_task_limits(void *out, size_t count, size_t offset) {
    static const struct { const char *name, *unit; } rows[R_COUNT] = {
        {"Max cpu time", "seconds"}, {"Max file size", "bytes"}, {"Max data size", "bytes"},
        {"Max stack size", "bytes"}, {"Max core file size", "bytes"}, {"Max resident set", "bytes"},
        {"Max processes", "processes"}, {"Max open files", "files"}, {"Max locked memory", "bytes"},
        {"Max address space", "bytes"}, {"Max file locks", "locks"}, {"Max pending signals", "signals"},
        {"Max msgqueue size", "bytes"}, {"Max nice priority", ""}, {"Max realtime priority", ""},
        {"Max realtime timeout", "us"}
    };
    char buf[80 * (1 + R_COUNT)] =
        "Limit                     Soft Limit           Hard Limit           Units     \n";
    size_t used = strlen(buf);
    for (unsigned i = 0; i < R_COUNT; i++) {
        char pair[2][21];
        for (unsigned j = 0; j < 2; j++) {
            if (limits[i][j] == UINT64_MAX)
                strcpy(pair[j], "unlimited");
            else
                snprintf(pair[j], sizeof pair[j], "%lu", limits[i][j]);
        }
        int n = snprintf(buf + used, sizeof buf - used, "%-25s %-20s %-20s %-*s\n",
                         rows[i].name, pair[0], pair[1], *rows[i].unit ? 10 : 0, rows[i].unit);
        if (n < 0 || (size_t)n >= sizeof buf - used)
            return -75;
        used += n;
    }
    if (offset >= used)
        return 0;
    if (count > used - offset)
        count = used - offset;
    memcpy(out, buf + offset, count);
    return (long)count;
}
