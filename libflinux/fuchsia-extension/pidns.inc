// SPDX-License-Identifier: GPL-2.0-only
// The PAL, Binder, wait table and the inherited /proc mount use outer IDs.
// Translate only PID arguments, after seccomp and before dispatch. Preserve
// the guest register file for interrupted and restarted syscalls.
static int pidns_translate(long nr, uint64_t *args, uint64_t *xp) {
    unsigned mask;
    switch (nr) {
    case FL_tgkill: case FL_rt_tgsigqueueinfo: case FL_setpgid:
        mask = 3;
        break;
    case FL_getpriority: case FL_setpriority:
        if (args[0] == 2)
            return 0;
        mask = 2;
        break;
    case FL_kill:
        // Group zero can include processes outside this PID namespace.
        // An inherited parent group has no ID in the child.
        if (!(int)args[0] && !fl_pidns_inner(pgid)) {
            memcpy(xp, args, 6 * sizeof *args);
            xp[0] = pid;
            return 1;
        }
        if ((int)args[0] < 0)
            return -ESRCH;
        mask = 1;
        break;
    case FL_pidfd_open: case FL_tkill: case FL_rt_sigqueueinfo:
    case FL_getpgid: case FL_getsid: case FL_prlimit64: case FL_get_robust_list:
    case FL_sched_setaffinity: case FL_sched_getaffinity:
    case FL_sched_setscheduler: case FL_sched_getscheduler:
    case FL_sched_setparam: case FL_sched_getparam: case FL_sched_rr_get_interval:
    case FL_sched_setattr: case FL_sched_getattr:
        mask = 1;
        break;
    default:
        return 0;
    }
    memcpy(xp, args, 6 * sizeof *args);
    for (unsigned i = 0; i < 2; ++i) {
        if (!(mask & (1u << i)) || (int)args[i] <= 0)
            continue;
        int target = fl_pidns_outer((int)args[i]);
        if (target < 0)
            return target;
        xp[i] = target;
    }
    return 1;
}
