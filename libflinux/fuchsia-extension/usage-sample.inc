// SPDX-License-Identifier: GPL-2.0-only
static struct fl_usage_sample process_sample(unsigned slot, int rss) {
    struct fl_usage_sample usage = {.ns = slot ? 0 : retired_cpu};
    for (unsigned i = slot ? slot : 1; i < (slot ? slot + 1 : FL_THREAD_SLOTS); ++i) {
        if (!signals[i].live)
            continue;
        int64_t t = itimer_runtime(i);
        if (t > 0)
            usage.ns += t;
    }
    if (rss) {
        struct proc_pages pages = {0};
        if (!proc_task_pages(&pages) && pages.resident > proc_local.peak_pages)
            proc_local.peak_pages = pages.resident;
        usage.max_kib = proc_local.peak_pages * 4;
    }
    return usage;
}
static void finish_usage(void) {
    if (!tasks || pid <= 0 || pid >= FL_PID_LIMIT)
        return;
    struct fl_usage_sample total = process_sample(0, 1);
    add_usage(&total, reaped_usage);
    struct proc_slot *p = &tasks->proc[pid];
    p->exit_max_kib = total.max_kib;
    p->exit_ns = total.ns;
}
static struct fl_usage_sample child_sample(unsigned child, zx_handle_t handle) {
    if (tasks && tasks->proc[child].zombie)
        return (struct fl_usage_sample){tasks->proc[child].exit_ns, tasks->proc[child].exit_max_kib};
    // An externally terminated runner cannot publish its last sample.
    zx_info_task_runtime_t r = {0};
    if (zx_object_get_info(handle, ZX_INFO_TASK_RUNTIME, &r, sizeof r, NULL, NULL))
        return (struct fl_usage_sample){0};
    return (struct fl_usage_sample){.ns = r.cpu_time};
}
static long guest_usage(int tid, long nr, uint64_t *x) {
    if (nr == FL_times) {
        if (x[0]) {
            uint64_t ticks[4] = {process_sample(0, 0).ns / itimer_tick, 0,
                                 reaped_usage.ns / itimer_tick, 0};
            if (__arch_copy_to_user((void *)x[0], ticks, sizeof ticks))
                return -14;
        }
        return zx_clock_get_monotonic() / itimer_tick;
    }
    switch ((int)x[0]) {
    case -1: return copy_usage(x[1], reaped_usage);
    case 0: return copy_usage(x[1], process_sample(0, 1));
    case 1: return copy_usage(x[1], process_sample(fl_thread_slot(tid, pid), 1));
    default: return -22;
    }
}
