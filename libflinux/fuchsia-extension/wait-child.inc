// SPDX-License-Identifier: GPL-2.0-only
// Each supervisor owns a fixed set of direct child handles. The observer
// takes temporary copies. A successful wait releases the original handles.
// Guest exit_group passes the low byte to Zircon. Negative kernel kill
// results use a separate namespace and map to a signalled wait status.
// Guest exit_group is masked to eight bits. Reserve a separate supervisor
// range for fatal signals so normal exits (including 137) stay distinguishable.
enum { FL_SIGNAL_EXIT = 0x53470000 };
static int child_wait_status(int64_t rc) {
    if (rc > FL_SIGNAL_EXIT && rc <= FL_SIGNAL_EXIT + 64)
        return (int)(rc - FL_SIGNAL_EXIT);
    return rc <= ZX_TASK_RETCODE_SYSCALL_KILL && rc >= ZX_TASK_RETCODE_CRITICAL_PROCESS_KILL
               ? 9 : ((unsigned)rc & 255) << 8;
}
// ARM64 Linux waitid writes the SIGCHLD fields through si_status. The
// siginfo union starts at offset 16. Do not overwrite the caller's tail.
enum {
    FL_WNOHANG = 1, FL_WSTOPPED = 2, FL_WEXITED = 4, FL_WCONTINUED = 8,
    FL_WAIT_PIDFD_AGAIN = 0x10000, // internal only, excluded from guest flag mask
    FL_WAIT_SIGINFO = 0x20000, // internal only: waitid siginfo vs wait4 status word
    FL_WNOWAIT = 0x01000000, FL_WNOTHREAD = 0x20000000, FL_WALL = 0x40000000,
    FL_WCLONE = 0x80000000u,
};
#define FL_WAIT_COMMON (FL_WNOHANG | FL_WSTOPPED | FL_WCONTINUED | FL_WNOTHREAD | FL_WALL | FL_WCLONE)
static long copy_child_info(uintptr_t dst, int child, int code) {
    if (!dst)
        return 0;
    int32_t result[7] = {0};
    if (child) {
        result[0] = 17; // SIGCHLD
        result[2] = (code & 127) ? 2 : 1; // CLD_KILLED or CLD_EXITED
        result[4] = child;
        result[5] = task_real_uid(child);
        result[6] = (code & 127) ? code & 127 : code >> 8;
    }
    return __arch_copy_to_user((void *)dst, result, sizeof result) ? -14 : 0;
}

// Called with the guest gate held. A failed copyout leaves the waitable
// process, its signal channel and its PID reservation intact.
static long scan_children(int first, int last, int group, uintptr_t status, unsigned options,
                          uintptr_t usage, zx_wait_item_t *items, unsigned *count) {
    // Linux 6.6 kernel/exit.c eligible_child and do_wait. clone_guest
    // only creates SIGCHLD children. CLONE_THREAD is never waitable here.
    if (!direct_children || (options & (FL_WCLONE | FL_WALL)) == FL_WCLONE)
        return -10;
    int blocking = !(options & FL_WNOHANG);
    for (int child = first; child < last;
         child = child + 1 == last ? last : next_child(child + 1)) {
        zx_handle_t handle = children[child];
        if (!handle)
            continue;
        if ((options & FL_WNOTHREAD) && child_owner[child] != fl_signal_reader())
            continue;
        if (group) {
            int sid, actual;
            if (fl_session_query(child, &sid, &actual) || group != actual)
                continue;
        }
        // Stops and continues are never reported by this runner; Linux still
        // matches exits for wait4 (WEXITED implied) and WNOHANG polls return 0.
        zx_status_t rc = zx_object_wait_one(handle, ZX_PROCESS_TERMINATED, 0, NULL);
        if (rc == ZX_ERR_TIMED_OUT) {
            if (*count < ZX_WAIT_MANY_MAX_ITEMS) {
                zx_handle_t copy = 0;
                if (blocking && zx_handle_duplicate(handle, ZX_RIGHT_WAIT, &copy))
                    return -12;
                items[(*count)++] = (zx_wait_item_t){copy, ZX_PROCESS_TERMINATED, 0};
            }
            continue;
        }
        zx_info_process_t info;
        if (rc || zx_object_get_info(handle, ZX_INFO_PROCESS, &info, sizeof info, NULL, NULL))
            return -5;
        struct fl_usage_sample sample = child_sample(child, handle);
        if (usage && copy_usage(usage, sample))
            return -14;
        int code = child_wait_status(info.return_code);
        if (options & FL_WAIT_SIGINFO) {
            if (copy_child_info(status, child, code))
                return -14;
            if (options & FL_WNOWAIT)
                return child;
        } else if (status && __arch_copy_to_user((void *)status, &code, sizeof code)) {
            return -14;
        }
        unsigned generation = fl_session_generation(child);
        add_usage(&reaped_usage, sample);
        forget_child(child, generation);
        zx_handle_t endpoint = atomic_exchange(&signal_clients[child], 0);
        if (endpoint)
            zx_handle_close(endpoint);
        atomic_fetch_and(&child_bits[child / 64], ~(1UL << (child % 64)));
        children[child] = 0;
        --direct_children;
        child_owner[child] = 0;
        zx_handle_close(handle);
        task_remove(child);
        if (fl_session_reap(child, generation))
            return -5;
        LOG("FL_WAIT parent=%d child=%d status=%d\n", pid, child, code);
        return child;
    }
    if (!*count)
        return -10;
    if (options & FL_WAIT_PIDFD_AGAIN)
        return -11; // O_NONBLOCK without WNOHANG leaves siginfo untouched.
    if (!blocking && (options & FL_WAIT_SIGINFO))
        return copy_child_info(status, 0, 0);
    return 0;
}
static long wait_matching_child(int wanted, int group, uintptr_t status, unsigned options,
                                uintptr_t usage, unsigned bound_generation) {
    if (group >= FL_PID_LIMIT || wanted == 1 || wanted >= FL_PID_LIMIT)
        return -10;
    int first = wanted ? wanted : 2;
    int last = wanted ? wanted + 1 : FL_PID_LIMIT;
    unsigned generation = bound_generation ? bound_generation :
                          wanted ? fl_session_generation(first) : 0;
    for (;;) {
        zx_wait_item_t items[ZX_WAIT_MANY_MAX_ITEMS];
        unsigned count = 0;
        lock_guest();
        long result = wanted && fl_session_generation(first) != generation ? -10 :
            scan_children(first, last, group, status, options, usage, items, &count);
        unlock_guest();
        if (options & 1)
            return result;
        // A second waiter can consume the status while we sleep. Duplicates
        // keep the original process identity pinned across that close.
        zx_status_t rc = 0;
        if (!result) {
            zx_time_t limit = !wanted ? zx_deadline_after(10000000) : ZX_TIME_INFINITE;
            block_futex_boundary(1);
            rc = zx_object_wait_many(items, count, limit);
            block_futex_boundary(0);
        }
        for (unsigned i = 0; i < count; i++)
            zx_handle_close(items[i].handle);
        if (result)
            return result;
        if (rc && rc != ZX_ERR_TIMED_OUT)
            return -5;
    }
}

static long wait_child(int wanted, uintptr_t status, unsigned options, uintptr_t usage) {
    if (options & ~FL_WAIT_COMMON)
        return -22;
    if (wanted == INT32_MIN)
        return -3;
    // Take a snapshot of the caller's group when the operation begins.
    int group = wanted == 0 ? liblinux_pal_get_pgid() : wanted < -1 ? -wanted : 0;
    return group < 0 ? group : wait_matching_child(wanted > 0 ? wanted : 0, group, status, options, usage, 0);
}

static long wait_child_id(int which, int id, uintptr_t info, unsigned options, uintptr_t usage) {
    if (options & ~(FL_WAIT_COMMON | FL_WEXITED | FL_WNOWAIT) ||
        !(options & (FL_WEXITED | FL_WSTOPPED | FL_WCONTINUED)))
        return -22;
    int wanted = 0, group = 0;
    unsigned generation = 0;
    switch (which) {
    case 0: // P_ALL
        break;
    case 1: // P_PID
        if (id <= 0)
            return -22;
        wanted = id;
        break;
    case 2: // P_PGID
        if (id < 0)
            return -22;
        group = id ? id : liblinux_pal_get_pgid();
        if (group < 0)
            return group;
        break;
    case 3: { // P_PIDFD, Huawei kernel/exit.c kernel_waitid
        if (id < 0)
            return -22;
        struct guest_pidfd_ref ref;
        unsigned flags;
        lock_guest();
        int rc = guest_pidfd_get(id, &ref, &flags);
        unlock_guest();
        if (rc)
            return rc;
        // Snapshot once. Concurrent close/dup2 must not retarget a sleep.
        wanted = ref.target;
        generation = ref.generation;
        if ((flags & 0x800u) && !(options & FL_WNOHANG))
            options |= FL_WNOHANG | FL_WAIT_PIDFD_AGAIN;
        break;
    }
    default:
        return -22;
    }
    long result = wait_matching_child(wanted, group, info, options | FL_WAIT_SIGINFO, usage, generation);
    return result > 0 ? 0 : result;
}
