// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stdatomic.h>
enum { TASK_WORDS = (FL_PID_LIMIT + 63) / 64 };
// Supervisor-only public process metadata. Publication is generation tagged
// and checked against the reader's credentials and the active SELinux policy.
struct proc_summary {
    uint64_t started, ticks, sampled, pages[5], rsslim, peak_pages;
    unsigned generation, parent, parent_generation, uid[3], gid[3];
    int nice;
    char comm[16], domain[128];
};
enum { PROC_WORDS = sizeof(struct proc_summary) / sizeof(uint64_t) };
_Static_assert(PROC_WORDS * sizeof(uint64_t) == sizeof(struct proc_summary), "summary words");
struct proc_slot {
    _Atomic unsigned sequence, zombie, refresh;
    _Atomic uint64_t exit_ns, exit_max_kib;
    // One atomic snapshot: generation, monotonic seconds (mod 16384), count.
    _Atomic uint64_t handles;
    _Atomic uint64_t words[PROC_WORDS];
};
#include "pids-state.h"
#include "device-limits.h"
#include "proc-ext-state.h"
struct psi_task_sample {
    _Atomic uint64_t stamp;
    _Atomic unsigned nonidle, stalled, tasks;
};
struct psi_shared {
    _Atomic unsigned owner;
    struct psi_task_sample task[FL_PID_LIMIT];
};
struct dev_attrs {
    _Atomic uint64_t owner;
    _Atomic unsigned mode, value;
    _Atomic uint64_t stamp;
};
#include "power-state.h"
#include "extra-dev-state.h"
#include "vx-state.h"
#include "hmdfs-local.h"
struct task_table {
    struct hm_state hm;
    _Atomic unsigned ffs_mounts;
    struct fl_power_state power;
    struct fl_extra_state extra;
    struct dev_attrs dev_attrs[FL_ALL_DEVICE_MAX];
    _Atomic uint64_t groups[(TASK_WORDS + 63) / 64];
    _Atomic uint64_t bits[TASK_WORDS];
    _Atomic uint64_t owner[FL_PID_LIMIT];
    struct proc_slot proc[FL_PID_LIMIT];
    struct psi_shared psi;
    // Shared across init, fork and subsequent exec in this guest only.
    _Atomic unsigned cmdline_gid;
    struct cg_state pids, memory, cpuset, cpu;
    struct proc_ext_state proc_ext;
    struct vx_meta vx_dev[VX_DEV_STATE_MAX];
    struct vx_meta vx_fs[VX_FS_STATE_MAX];
    struct vx_meta vx_dir[VX_DIR_STATE_MAX];
    unsigned char vx_win[VX_DEV_STATE_MAX][VX_WIN_SIZE];
};

// Both /proc/<tid>/limits and /proc/<tgid>/task/<tid>/limits refer to
// task->signal->rlim. Resolve only this guest's live tasks, never host IDs.
static inline unsigned proc_task_number(const char **path) {
    const char *p = *path;
    if (*p < '1' || *p > '9')
        return 0;
    unsigned id = 0;
    do {
        unsigned digit = *p++ - '0';
        if (id > (0x7fffffffU - digit) / 10)
            return 0;
        id = 10 * id + digit;
    } while (*p >= '0' && *p <= '9');
    *path = p;
    return id;
}
