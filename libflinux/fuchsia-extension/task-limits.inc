// SPDX-License-Identifier: GPL-2.0-only
#include <stdio.h>
#include <sched.h>
// ARM64 Linux 6.6 include/asm-generic/resource.h and kernel/fork.c:
// set_max_threads() budgets 1/8 of RAM for kernel stacks. On the 4 KiB
// non-KASAN ARM64 profile arch/arm64/include/asm/memory.h uses 1 << 14.
// This is separate from the supervisor's per-address-space slot capacity.
enum {
    R_STACK = 3, R_NPROC = 6, R_NOFILE = 7, R_MEMLOCK = 8, R_SIGPENDING = 11,
    R_NICE = 13, R_RTPRIO = 14, R_COUNT = 16
};
#define UNBOUNDED_PAIR {UINT64_MAX, UINT64_MAX}
static uint64_t limits[R_COUNT][2] = {
    [0] = UNBOUNDED_PAIR, [1] = UNBOUNDED_PAIR, [2] = UNBOUNDED_PAIR,
    [R_STACK] = {STACK_LIMIT, STACK_LIMIT}, [4] = {0, UINT64_MAX}, [5] = UNBOUNDED_PAIR,
    [R_NOFILE] = {FL_NOFILE_INITIAL, FL_NOFILE_MAX}, [R_MEMLOCK] = {FL_MLOCK_LIMIT, FL_MLOCK_LIMIT},
    [9] = UNBOUNDED_PAIR, [10] = UNBOUNDED_PAIR, [12] = {819200, 819200}, [15] = UNBOUNDED_PAIR
};
#undef UNBOUNDED_PAIR
static unsigned max_tasks;
unsigned guest_threads_max(void) {
    uint64_t count = zx_system_get_physmem() / ((1UL << 14) * 8);
    return count < 20 ? 20 : count > 0x3fffffff ? 0x3fffffff : count;
}
static void init_task_limits(void) {
    if (max_tasks)
        return;
    max_tasks = guest_threads_max();
    for (unsigned i = 0; i < 2; ++i)
        limits[R_NPROC][i] = limits[R_SIGPENDING][i] = max_tasks / 2;
}

// One writer per process under its gate. The parent publishes a child
// before launch and removes it only after successful reaping or rollback.
// Keep a single atomic (real UID, tasks) pair to avoid torn credential
// transfers. No cross-process mutex can be stranded by a killed process.
// Walk only populated PID groups and live entries, not all 32768 PIDs.
#include "proc-table.h"
struct task_table *tasks;
unsigned guest_cmdline_gid(void) {
    return tasks ? atomic_load(&tasks->cmdline_gid) : 0;
}
int guest_cmdline_chown(unsigned uid, unsigned gid) {
    // The commercial init.cfg assigns /proc/cmdline to root:radio.
    if ((uid && uid != UINT32_MAX) || (gid && gid != 1001 && gid != UINT32_MAX))
        return -1;
    if (!tasks)
        return -19;
    if (gid != UINT32_MAX)
        atomic_store(&tasks->cmdline_gid, gid);
    return 0;
}
// SIGCHLD and parent-death signals report task_uid(), including zombies.
static unsigned task_real_uid(unsigned id) {
    uint64_t owner = tasks && id < FL_PID_LIMIT ? tasks->owner[id] : 0;
    return (unsigned)owner ? (unsigned)(owner >> 32) : (unsigned)-1;
}
#include "pids.inc"
static int nproc_exceeded;
static void task_publish(unsigned id, unsigned uid, unsigned count) {
    unsigned word = id / 64;
    tasks->proc[id].sequence = 0;
    tasks->proc[id].zombie = 0;
    tasks->proc[id].refresh = 0;
    tasks->psi.task[id] = (struct psi_task_sample){0};
    tasks->owner[id] = ((uint64_t)uid << 32) | count;
    atomic_fetch_or(&tasks->bits[word], 1UL << (id % 64));
    atomic_fetch_or(&tasks->groups[word / 64], 1UL << (word % 64));
}
static void task_remove(unsigned id) {
    if (!tasks)
        return;
    unsigned word = id / 64;
    tasks->proc[id].sequence = 0;
    tasks->psi.task[id] = (struct psi_task_sample){0};
    unsigned psi_owner = id;
    atomic_compare_exchange_strong(&tasks->psi.owner, &psi_owner, 0);
    tasks->owner[id] = 0;
    tasks->pids.member[id] = 0;
    tasks->memory.member[id] = 0;
    tasks->cpuset.member[id] = 0;
    tasks->cpu.member[id] = 0;
    for (unsigned i = 0; i < CG_EXTRA_TREES; ++i)
        tasks->pids.extra.trees[i].member[id] = 0;
    // A supervisor forcibly terminated during a short tree operation cannot
    // keep the next generation (or the rest of the guest) locked out.
    unsigned holder = id;
    atomic_compare_exchange_strong(&tasks->pids.holder, &holder, 0);
    atomic_fetch_and(&tasks->bits[word], ~(1UL << (id % 64)));
    // The group bitmap is a high-water hint. Keeping empty groups marked
    // avoids racing another publisher; no more than 512 words are scanned.
}
static unsigned task_total(unsigned uid, unsigned *same_uid) {
    unsigned total = 0, owned = 0;
    if (!tasks) {
        total = owned = 1;
    } else {
        for (unsigned i = 0; i < (TASK_WORDS + 63) / 64; ++i) {
            for (uint64_t groups = tasks->groups[i]; groups; groups &= groups - 1) {
                unsigned word = 64 * i + __builtin_ctzl(groups);
                for (uint64_t bits = tasks->bits[word]; bits; bits &= bits - 1) {
                    unsigned id = word * 64 + __builtin_ctzl(bits);
                    uint64_t pair = tasks->owner[id];
                    unsigned n = (unsigned)pair;
                    total += n;
                    if ((pair >> 32) == uid)
                        owned += n;
                }
            }
        }
    }
    if (same_uid)
        *same_uid = owned;
    return total;
}
static int over_uid_limit(void) {
    unsigned owned;
    task_total(cred.ruid, &owned);
    return cred.ruid && owned > limits[R_NPROC][0];
}
static void task_change_uid(void) {
    if (tasks) {
        unsigned count = (unsigned)tasks->owner[pid];
        tasks->owner[pid] = ((uint64_t)cred.ruid << 32) | count;
    }
    // Linux kernel/sys.c flag_nproc_exceeded defers failure until exec.
    nproc_exceeded = over_uid_limit();
}
static int task_exec_check(void) {
    if (nproc_exceeded && over_uid_limit())
        return -11;
    nproc_exceeded = 0;
    return 0;
}
// One charge remains for a zombie until wait consumes it.
static void task_zombie(void) {
    if (tasks) {
        unsigned psi_owner = pid;
        atomic_compare_exchange_strong(&tasks->psi.owner, &psi_owner, 0);
        tasks->proc[pid].zombie = 1;
        tasks->owner[pid] = ((uint64_t)cred.ruid << 32) | 1;
    }
}
static void task_drop_thread(void) {
    if (!tasks)
        return;
    uint64_t old = atomic_load(&tasks->owner[pid]);
    while ((uint32_t)old > 1) {
        if (atomic_compare_exchange_weak(&tasks->owner[pid], &old, old - 1))
            break;
    }
}
// pids.c pids_can_fork() charges 1 for every clone, including CLONE_THREAD;
// pids_uncharge runs on exit/failed copy_process. owner[leader] low 32 bits is
// that thread charge (1 for the leader, +1 per live secondary thread), so
// cg_count summing owner[] low words already counts threads rather than TGIDs.
// RLIMIT_NPROC (fork.c is_rlimit() thread check) likewise counts user threads.
static void task_cg_enter_slow_log(unsigned holder, unsigned rounds) {
    static _Atomic unsigned lock_logs;
    unsigned n = atomic_fetch_add(&lock_logs, 1) + 1;
    if (n <= 16 || !(n & (n - 1))) {
#ifdef LOG
        LOG("FL_CG_LOCK_SLOW pid=%u holder=%u rounds=%u n=%u\n", (unsigned)pid, holder, rounds, n);
#else
        fprintf(stderr, "FL_CG_LOCK_SLOW pid=%u holder=%u rounds=%u n=%u\n", (unsigned)pid, holder, rounds, n);
#endif
    }
}
static int task_cg_enter(void) {
    for (unsigned attempt = 0; attempt < 600; ++attempt) {
        unsigned holder = atomic_load(&tasks->pids.holder);
        // task_remove clears holder on normal reap; if a supervisor died before
        // reaping its row, an owner==0 slot still identifies an abandoned lock.
        if (holder && holder < FL_PID_LIMIT && holder != (unsigned)pid &&
            !atomic_load(&tasks->owner[holder])) {
            unsigned stale = holder;
            atomic_compare_exchange_weak(&tasks->pids.holder, &stale, 0);
        }
        unsigned empty = 0;
        if (atomic_compare_exchange_strong(&tasks->pids.holder, &empty, (unsigned)pid))
            return 0;
        for (unsigned spin = 0; spin < 32; ++spin)
            sched_yield();
        if (attempt == 64 || attempt == 256)
            task_cg_enter_slow_log(holder, attempt);
        if (attempt >= 128) {
#ifdef __Fuchsia__
            zx_nanosleep(zx_clock_get_monotonic() + 1000000);
#else
            sched_yield();
#endif
        }
    }
    return -EAGAIN;
}
static void task_eagain_report(const char *why, unsigned cg_own) {
    static _Atomic unsigned reports;
    unsigned n = atomic_fetch_add(&reports, 1) + 1;
    if (n <= 32 || !(n & (n - 1))) {
        unsigned owned = 0;
        unsigned total = task_total(cred.ruid, &owned);
#ifdef LOG
        LOG("FL_THREAD_EAGAIN pid=%u uid=%u why=%s total=%u owned=%u max_tasks=%u nproc_lim=%llu cg_own=%u n=%u\n",
            (unsigned)pid, cred.ruid, why, total, owned, max_tasks,
            (unsigned long long)limits[R_NPROC][0], cg_own, n);
#else
        fprintf(stderr, "FL_THREAD_EAGAIN pid=%u uid=%u why=%s total=%u owned=%u max_tasks=%u nproc_lim=%llu cg_own=%u n=%u\n",
            (unsigned)pid, cred.ruid, why, total, owned, max_tasks,
            (unsigned long long)limits[R_NPROC][0], cg_own, n);
#endif
    }
}
static int task_reserve(unsigned id) {
    if (!tasks)
        return 0;
    int cg = guest_pids_mounted() || guest_memory_mounted() ||
             tasks->cpuset.mounted || tasks->cpu.mounted;
    for (unsigned i = 0; !cg && i < CG_EXTRA_TREES; ++i)
        cg = tasks->pids.extra.trees[i].mounted;
    if (cg && task_cg_enter()) {
        task_eagain_report("cg_enter", 0);
        return -EAGAIN;
    }
    if (cg) {
        if (cg_blocked(0)) {
            unsigned own = tasks->pids.member[pid];
            cg_leave();
            task_eagain_report("cg_pids_max", own);
            return -EAGAIN;
        }
        if (cg_blocked(CG_TREE_V2)) {
            unsigned own = tasks->pids.member[pid];
            cg_leave();
            task_eagain_report("cg_v2_pids_max", own);
            return -EAGAIN;
        }
    }
    if (id != (unsigned)pid) {
        tasks->pids.member[id] = tasks->pids.member[pid];
        tasks->memory.member[id] = tasks->memory.member[pid];
        tasks->cpuset.member[id] = tasks->cpuset.member[pid];
        tasks->cpu.member[id] = tasks->cpu.member[pid];
        for (unsigned i = 0; i < CG_EXTRA_TREES; ++i) {
            struct cg_extra_hier *h = &tasks->pids.extra.trees[i];
            h->member[id] = h->member[pid];
        }
    }
    if (id == (unsigned)pid)
        atomic_fetch_add(&tasks->owner[id], 1);
    else
        task_publish(id, cred.ruid, 1);
    if (cg)
        cg_leave();
    unsigned owned;
    unsigned total = task_total(cred.ruid, &owned);
    // Huawei kernel/fork.c copy_process: check global capacity separately
    // from the per-real-UID exemption for init_user, SYS_ADMIN and RESOURCE.
    if (total > max_tasks || (owned > limits[R_NPROC][0] && cred.ruid &&
        !(cred.effective & ((1UL << 21) | (1UL << 24))))) {
        if (id == (unsigned)pid)
            task_drop_thread();
        else
            task_remove(id);
        task_eagain_report(total > max_tasks ? "max_tasks" : "nproc_limit", 0);
        return -11;
    }
    nproc_exceeded = 0;
    return 0;
}
