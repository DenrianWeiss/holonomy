#include <threads.h>
#include <stdatomic.h>
#include <stdlib.h>
#include "clone-flags.inc"
struct start {
    zx_restricted_state_t regs;
    struct image init, ld;
    int tid;
    uintptr_t clear;
    struct simd fp;
    uint64_t mask, token, first;
    struct guest_mount_ns *view;
};
// Keep thread ids clear of guest process ids (below FL_PID_LIMIT).
#define FIRST_TID FL_PID_LIMIT
#include "signals.inc"
// Huawei arch/liblinux/kernel/fork.c separates task setup from final
// liblinux_thread_exit. Like Starnix PidTable, keep the occupied ID until
// the last user is detached. This PAL has a bounded TID namespace, so walk
// it cyclically and skip live, starting and retiring tasks. signals[].live
// alone cannot cover clone setup or teardown after the clear-TID wake.
static void release_tid(int tid);
static unsigned char tid_reserved[FL_SECONDARY_THREADS];
static unsigned tid_cursor, tid_slot_exhausted_logs;
static int reserve_tid(void) {
    int slot = -1;
    unsigned no_slot = 0;
    GATE_LOCK();
    for (unsigned n = 0; n < FL_SECONDARY_THREADS; ++n) {
        unsigned i = tid_cursor;
        tid_cursor = (i + 1) % FL_SECONDARY_THREADS;
        // signals slot mapping is fl_thread_slot(FIRST_TID + i, pid) == i + 2.
        if (!tid_reserved[i] && !signals[fl_thread_slot(FIRST_TID + i, pid)].live) {
            // Publish the local reservation before dropping GATE so thread
            // exit cleanup cannot race a slot whose task charge is pending.
            tid_reserved[i] = 1;
            slot = (int)i;
            break;
        }
    }
    if (slot < 0)
        no_slot = ++tid_slot_exhausted_logs;
    GATE_UNLOCK();
    if (slot < 0) {
        if (no_slot <= 16 || !(no_slot & (no_slot - 1)))
            LOG("FL_THREAD_EAGAIN pid=%u uid=%u why=tid_slots total=0 owned=0 max_tasks=%u nproc_lim=%llu\n",
                (unsigned)pid, cred.ruid, max_tasks, (unsigned long long)limits[R_NPROC][0]);
        return -11;
    }
    int tid = FIRST_TID + slot;
    // Never spin for the cross-process cgroup lock while holding process GATE.
    int rc = task_reserve(pid);
    if (rc) {
        // task_reserve rolls back its own charge on failure; release_tid would
        // drop a charge belonging to another thread of this process.
        GATE_LOCK();
        tid_reserved[slot] = 0;
        GATE_UNLOCK();
        return rc == -EAGAIN ? -11 : rc;
    }
    return tid;
}
static void release_tid(int tid) {
    if (tid < FIRST_TID || tid >= FL_TID_LIMIT)
        return;
    GATE_LOCK();
    if (tid_reserved[tid - FIRST_TID]) {
        task_drop_thread();
        tid_reserved[tid - FIRST_TID] = 0;
    }
    GATE_UNLOCK();
}
static int secondary_tasks_busy(void) {
    int busy = 0;
    GATE_LOCK();
    for (unsigned i = 0; i < FL_SECONDARY_THREADS; ++i)
        if (tid_reserved[i] || signals[i + 2].live) {
            busy = 1;
            break;
        }
    GATE_UNLOCK();
    return busy;
}
static int run(void *);
static long spawn_thread(zx_restricted_state_t *state, struct image init, struct image ld,
                         struct simd *fp) {
    uint64_t *x = state->x;
    if (!fl_clone_thread_flags_valid(x[0], x[1]))
        return -22;
    struct start *s = malloc(sizeof *s);
    if (!s)
        return -12;
    int tid = reserve_tid();
    if (tid < 0) {
        free(s);
        return tid;
    }
    *s = (struct start){*state, init, ld, tid, (x[0] & 0x200000) ? x[4] : 0, *fp, blocked,
                        native_id(), native_first_id(), NULL};
    s->regs.x[0] = 0;
    s->regs.sp = x[1];
    if (x[0] & 0x80000)
        s->regs.tpidr_el0 = x[3];
    if (((x[0] & 0x100000) && __arch_copy_to_user((void *)x[2], &tid, 4)) ||
        ((x[0] & 0x1000000) && __arch_copy_to_user((void *)x[4], &tid, 4))) {
        free(s);
        release_tid(tid);
        return -14;
    }
    int rc = filter_clone(tid);
    if (rc) {
        free(s);
        release_tid(tid);
        return rc;
    }
    fl_guest_affinity_seed(tid, fl_guest_affinity_current());
    signal_thread(tid, blocked, 1);
    thrd_t thread;
    s->view = mount_ns_retain();
    if (thrd_create(&thread, run, s) != thrd_success) {
        filter_cancel_clone(tid);
        mount_ns_release(s->view);
        signal_thread(tid, 0, 0);
        free(s);
        release_tid(tid);
        return -11;
    }
    thrd_detach(thread);
    static atomic_uint created;
    unsigned sample = atomic_fetch_add_explicit(&created, 1, memory_order_relaxed) + 1;
    if (sample <= 2 || !(sample & (sample - 1)))
        LOG("FL_THREAD pid=%d tid=%d\n", pid, tid);
    return tid;
}
// Guest futex syscall dispatch lives in fb32-futex.inc (included by init.c)
// so host tests can exercise it without pulling in signals.inc.
