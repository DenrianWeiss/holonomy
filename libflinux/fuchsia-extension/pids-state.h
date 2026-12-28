// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stdatomic.h>
#include "pids.h"
#include "pressure.h"

#define CG_GROUP_MAX 1024
#define CG_EXTRA_TREES 12
#define CG_EXTRA_GROUP_MAX 256
#define CG_NODE_SLOTS 128
#define CG_DEPTH_MAX 24
#define CG_NAME_MAX 128
#define CG_DEV_RULES 64
#define CG_BLKIO_RULES 16

struct cg_node {
    unsigned mode, uid, gid;
};

struct cg_dev_rule {
    unsigned type, major, minor, access; // DEVCG type bits; UINT32_MAX = wildcard '*'
};

struct cg_blkio_rule {
    unsigned major, minor, kind;
    uint64_t value;
};

// Controller bits stored in mount kind_mask and per-group subtree_control.
enum {
    CG_CTRL_PIDS, CG_CTRL_MEMORY, CG_CTRL_CPU, CG_CTRL_CPUSET, CG_CTRL_BLKIO,
    CG_CTRL_FREEZER, CG_CTRL_WORKSET, CG_CTRL_DEVICES, CG_CTRL_STUNE,
    CG_CTRL_COUNT
};
enum {
    FB_PIDS = 1u << CG_CTRL_PIDS, FB_MEMORY = 1u << CG_CTRL_MEMORY,
    FB_CPU = 1u << CG_CTRL_CPU, FB_CPUSET = 1u << CG_CTRL_CPUSET,
    FB_BLKIO = 1u << CG_CTRL_BLKIO, FB_FREEZER = 1u << CG_CTRL_FREEZER,
    FB_WORKSET = 1u << CG_CTRL_WORKSET, FB_DEVICES = 1u << CG_CTRL_DEVICES,
    FB_STUNE = 1u << CG_CTRL_STUNE,
    FB_V2_CONTROLLERS = FB_PIDS | FB_MEMORY | FB_CPU | FB_CPUSET | FB_BLKIO
};

enum { CG_FREE_THAWED = 0, CG_FREE_FREEZING = 1, CG_FREE_FROZEN = 2 };

// Fixed-size per-group state in the shared task VMO. No cross-process pointers:
// member and group indices are plain integers, PSI state is atomic, and Zircon
// suspend tokens live only in the local supervisor's private handle table.
struct cg_group {
    unsigned parent, serial, max, peak, denied, cpus, mems, clone, shares;
    uint64_t events;
    struct psi_stats psi;
    struct cg_node node[CG_NODE_SLOTS];
    char path[512]; // path relative to hierarchy root ("/" for root group 0)

    unsigned notify_on_release, subtree_control, ctype;
    unsigned freezer_state, freeze_explicit_thaw, self_freeze;
    uint64_t max_depth, max_desc, frozen_usec;

    uint64_t mem_limit, mem_high, mem_low, mem_min, mem_soft, mem_max_usage, mem_failcnt;
    unsigned mem_limit_max, mem_high_max, mem_oom_disable, mem_swappiness, mem_move_charge;
    unsigned pressure_level;
    uint64_t mem_ev_low, mem_ev_high, mem_ev_max, mem_ev_oom, mem_ev_oom_kill;
    char mem_name[CG_NAME_MAX + 1];
    unsigned mem_app_score, mem_anon_wmark;
    unsigned char mem_zswapd[3];

    int64_t cpu_boost, cpu_vip_prio, cpu_uclamp_lat, cpu_uclamp_min, cpu_uclamp_max;
    int64_t cpu_ts_exempt, cpu_ts_max_delay, cpu_ts_pct, cpu_cfs_period, cpu_cfs_quota;
    int64_t cpu_rt_period, cpu_rt_runtime, cpu_rt_downgrade, cpu_rt_downgrade_nice;

    uint64_t blkio_weight, blkio_bfq_weight, blkio_stat_bytes;
    unsigned blkio_nrules;
    struct cg_blkio_rule blkio_rules[CG_BLKIO_RULES];

    unsigned dev_behavior, dev_nrules; // 0 = default allow, 1 = default deny
    struct cg_dev_rule dev_rules[CG_DEV_RULES];

    uint64_t ws_state, ws_refault, ws_activate, ws_young, ws_clear_count, ws_dfx, ws_error;
    int64_t stune_boost, stune_prefer_idle;
    char event_control[64];
};

struct cg_extra_hier {
    _Atomic unsigned mounted, member[FL_PID_LIMIT];
    unsigned used, serial, kind, hier_id;
    char label[64];
};

struct cg_mount_rec {
    _Atomic unsigned active;
    unsigned tree, v2, noprefix, mount_flags, kind_mask, hier_id;
    char target[256];
    char label[64];
    char opts[160];
};

struct cg_extra_pool {
    struct cg_extra_hier trees[CG_EXTRA_TREES];
    struct cg_group groups[CG_EXTRA_TREES][CG_EXTRA_GROUP_MAX];
    struct cg_mount_rec mounts[CG_MOUNT_SLOTS];
    unsigned next_hier_id;
};

// Demand-paged in the per-guest task VMO. Slot zero is the root group.
struct cg_state {
    _Atomic unsigned mounted, holder, member[FL_PID_LIMIT];
    unsigned used, serial;
    struct cg_group groups[CG_GROUP_MAX];
    _Atomic unsigned freeze_req[FL_PID_LIMIT];
    struct cg_extra_pool extra; // used through tasks->pids.extra for all extra trees and mounts
};
