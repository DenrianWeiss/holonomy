// SPDX-License-Identifier: GPL-2.0-only
// The guest gate protects slot allocation, teardown and the VMA registry.
// A slot belongs to this process only. No arbitrary process memory or raw
// supervisor state is exposed to the caller.
// Render and foundation record syscall boundaries. All fields below are
// protected by gate; use the epoch to reject an old boundary after re-entry.
static struct bbox_boundary {
    uint64_t epoch;
    long nr, start_ms, gate_ms, retired_ms;
    unsigned long wait_object, wait_op;
} bbox_boundaries[sizeof restricted / sizeof restricted[0]];

static int bbox_trace_enabled(void) {
    return !strcmp(exe_path, "/system/bin/render_service") ||
           !strcmp(guest_domain(), "u:r:foundation:s0");
}

static void bbox_trace_syscall(struct restricted_epoch *e, long nr, long start_ms,
                               int64_t acquired_ns, unsigned long object, unsigned long op) {
    long gate_ms = acquired_ns / 1000000 - start_ms;
    bbox_boundaries[e - restricted] = (struct bbox_boundary){
        .epoch = atomic_load_explicit(&e->epoch, memory_order_relaxed),
        .wait_object = object, .wait_op = op,
        .nr = nr, .start_ms = start_ms, .gate_ms = gate_ms > 0 ? gate_ms : 0};
}

static void bbox_trace_bind(struct restricted_epoch *e, const zx_restricted_state_t *state) {
    e->state = state;
    e->saved_pc = e->saved_fp = e->saved_sp = 0;
    if (!bbox_trace_enabled())
        return;
    struct bbox_boundary *b = &bbox_boundaries[e - restricted];
    *b = (struct bbox_boundary){0};
    if (!state)
        b->retired_ms = zx_clock_get_monotonic() / 1000000;
}

// A thread can be visible to tgkill and procfs before its restricted
// registers exist. A nonzero thread with no bound state is instead in
// teardown, before itimer_thread_exit releases that thread's handle.
static int bbox_target_status(unsigned slot) {
    if (!slot || !signals[slot].live)
        return -ESRCH;
    struct restricted_epoch *e = &restricted[slot];
    if (!atomic_load(&e->thread))
        return -EAGAIN;
    return e->state ? 0 : -ESRCH;
}

static void bbox_trace_probe(unsigned slot, unsigned tid, const char *source) {
    static unsigned emitted;
    if (!slot || emitted >= 64 || !bbox_trace_enabled())
        return;
    ++emitted;
    struct bbox_boundary *b = &bbox_boundaries[slot];
    int status = bbox_target_status(slot);
    uint64_t epoch = atomic_load(&restricted[slot].epoch);
    int matched = !status && b->start_ms && b->epoch == epoch && !(epoch & 1);
    const char *phase = status == -EAGAIN ? "starting" : status ? "gone" :
                        (epoch & 1) ? "guest" : matched ? "svc" : "transition";
    long ms = zx_clock_get_monotonic() / 1000000;
    LOG("FL_BBOX_TARGET pid=%u tid=%u source=%s ms=%ld phase=%s nr=%ld age_ms=%ld gate_ms=%ld retired_ms=%ld masked38=%u wait_obj=%lx wait_op=%lx\n",
        (unsigned)pid, tid, source, ms, phase, matched ? b->nr : -1L,
        matched ? ms - b->start_ms : 0L, matched ? b->gate_ms : 0L,
        status == -ESRCH ? b->retired_ms : 0L,
        signals[slot].live && !!(signals[slot].mask & (1ULL << 37)) ? 1u : 0u,
        matched ? b->wait_object : 0UL, matched ? b->wait_op : 0UL);
}

// Same-process xcollie readers may inspect any live task through an open
// bbox descriptor, including the caller. A trace_hold published before the
// epoch load either catches a running guest or prevents new guest execution.
// A bounded retry ensures a lost kick cannot freeze VM operations.
int guest_bbox_stack(int tid, char *out, int size) {
    if (tid <= 0 || !out || size <= 0)
        return -EINVAL;
    out[0] = 0;
    unsigned slot = fl_thread_slot((unsigned)tid, pid);
    bbox_trace_probe(slot, (unsigned)tid, "ioctl");
    int status = bbox_target_status(slot);
    if (status)
        return status;
    struct restricted_epoch *e = &restricted[slot];
    int rc = -EAGAIN;
    atomic_store(&e->trace_hold, 1);
    uint64_t epoch = atomic_load(&e->epoch);
    if (epoch & 1) {
        // The epoch is odd before fl_enter(). A kick in that interval
        // can race the transition, so resample before treating it as lost.
        // Neither a successful kick nor a timeout proves registers are ready.
        int64_t start = zx_clock_get_monotonic();
        int64_t next = start;
        while (atomic_load(&e->epoch) == epoch) {
            int64_t now = zx_clock_get_monotonic();
            if (now - start >= 5000000)
                goto release;
            if (now >= next) {
                int kick = itimer_kick(slot);
                if (kick && kick != ZX_ERR_BAD_STATE && kick != ZX_ERR_SHOULD_WAIT &&
                    atomic_load(&e->epoch) == epoch)
                    goto release;
                next = now + 1000000;
                if (atomic_load(&e->epoch) != epoch)
                    break;
            }
            thrd_yield();
        }
    }
    if (e->saved_pc && e->saved_sp) {
        struct fl_trace trace = {e->saved_sp, e->saved_fp, e->saved_pc, trace_limit, trace_module};
        rc = fl_trace_unwind(&trace, out, size, false);
    }
release:
    atomic_store(&e->trace_hold, 0);
    return rc;
}
