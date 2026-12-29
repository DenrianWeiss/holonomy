// SPDX-License-Identifier: GPL-2.0-only
// Caller owns the guest gate, which serializes BBox holds and thread
// registration. A process image spans multiple VMO clones and copies.
// Keep restricted writers out between copying a pointer and its target.
static void fork_release_peers(void) {
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i)
        if (atomic_load(&restricted[i].thread))
            atomic_store(&restricted[i].trace_hold, 0);
}

static int fork_hold_peers(void) {
    int64_t deadline = 0;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        struct restricted_epoch *e = restricted + i;
        if (!atomic_load(&e->thread))
            continue;
        atomic_store(&e->trace_hold, 1);
        // enter_guest publishes an odd epoch before testing trace_hold.
        // Once that epoch changes, re-entry will wait for the gate.
        uint64_t seen = atomic_load(&e->epoch);
        if (!(seen & 1))
            continue;
        int64_t retry = 0;
        while (atomic_load(&e->epoch) == seen) {
            int64_t now = zx_clock_get_monotonic();
            if (!deadline)
                deadline = now + 100000000;
            if (now >= deadline)
                goto failed;
            if (now >= retry) {
                int rc = itimer_kick(i);
                if (rc && rc != ZX_ERR_BAD_STATE && rc != ZX_ERR_SHOULD_WAIT &&
                    atomic_load(&e->epoch) == seen)
                    goto failed;
                retry = now + 1000000;
            }
            thrd_yield();
        }
    }
    return 0;
failed:
    fork_release_peers();
    return -EAGAIN;
}
