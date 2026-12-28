// SPDX-License-Identifier: GPL-2.0-only
// Synchronous SIGSYS keeps the original arguments and the post-SVC PC.
// A blocked or ignored synchronous failure cannot turn into a permit.
static void seccomp_trap(int tid, zx_restricted_state_t *r, struct simd *fp,
                         struct image init, struct image ld, unsigned detail) {
    int info[32] = {31, (int)detail, 1, 0, 0, 0, (int)r->x[8], (int)SC_ARM64};
    memcpy(info + 4, &r->pc, 8);
    GATE_LOCK();
    struct guest_action a = dispositions[30];
    if (a.handler <= 1 || (blocked & (1UL << 30)) ||
        build_signal_frame(r, fp, init, ld, a, info, blocked))
        terminate_guest_locked(31);
    signals[fl_thread_slot(tid, pid)].mask = blocked;
    if (a.flags & 0x80000000u)
        dispositions[30].handler = 0;
    GATE_UNLOCK();
}

enum sc_outcome { SC_EXECUTE, SC_SKIP, SC_END_THREAD };
static enum sc_outcome seccomp_check(int tid, zx_restricted_state_t *r, struct simd *fp,
                                      struct image init, struct image ld) {
    int mode = filter_mode();
    if (!mode)
        return SC_EXECUTE;
    struct sc_data data = {.nr = (int32_t)r->x[8], .arch = SC_ARM64, .pc = r->pc};
    memcpy(data.args, r->x, sizeof data.args);
    uint32_t verdict = filter_eval((const uint8_t *)&data);
    unsigned action = verdict & 0xffff0000u, detail = verdict & 65535;
    if (action == SC_ALLOW)
        return SC_EXECUTE;
    if (action == SC_LOG || filter_wants_log() || action == SC_KILL_PROCESS ||
        action == SC_KILL_THREAD || action == SC_TRAP)
        LOG("FL_FILTER_ACTION pid=%d tid=%d nr=%d action=%x\n", pid, tid, data.nr, action);
    switch (action) {
    case SC_LOG:
        return SC_EXECUTE;
    case SC_ERRNO: {
        r->x[0] = -(long)(detail > 4095 ? 4095 : detail);
        static atomic_uint deny_samples[512];
        unsigned nr_u = (unsigned)data.nr < 512 ? (unsigned)data.nr : 511;
        unsigned n = atomic_fetch_add_explicit(&deny_samples[nr_u], 1, memory_order_relaxed) + 1;
        if (n <= 8 || !(n & (n - 1)))
            LOG("FL_SECCOMP_ERRNO pid=%d nr=%d err=%u a0=%lx a1=%lx a2=%lx a3=%lx n=%u\n",
                pid, data.nr, detail, data.args[0], data.args[1], data.args[2], data.args[3], n);
        return SC_SKIP;
    }
    case SC_TRACE:
    case SC_NOTIFY:
        r->x[0] = -38;
        return SC_SKIP;
    case SC_TRAP:
        seccomp_trap(tid, r, fp, init, ld, detail);
        return SC_SKIP;
    case SC_KILL_THREAD:
        if (mode != 1) {
            GATE_LOCK();
            for (unsigned i = 0; i < FL_THREAD_SLOTS; ++i) {
                if (i != fl_thread_slot(tid, pid) && signals[i].live) {
                    signal_set_live(fl_thread_slot(tid, pid), 0);
                    GATE_UNLOCK();
                    return SC_END_THREAD;
                }
            }
            GATE_UNLOCK();
        }
        break;
    }
    terminate_guest(mode == 1 ? 9 : 31);
    return SC_SKIP;
}
