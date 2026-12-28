// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>

// OpenHarmony resourceschedule_qos_manager/services/include/qos_interface.h.
// QOS_EXT_ENABLE adds two int fields, a bool and three padding bytes.
#define FL_QOS_BASIC 0xc010cc01u
#define FL_QOS_EXT 0xc01ccc01u
// Legacy 8-byte _IOWR('q', nr, {int id, int value}) on /dev/qos_sched_ctrl.
// Verified from ROM libtag_sched_plugin.z.so CpuCommonUtil::SetQosInternal(int,int,bool):
// cmd = bool ? 0xc0087104 : 0xc0087102, wire {first_int=w1, second_int=w2}, and
// callers SetQos(tid, level, false) / SetGroupQos(group, level, true) /
// ProcessQosChangeLocked(pid, value, true) / SetLimitQos(tid, neg, false) plus
// libtask_controller.z.so "Set SysQos pid=%d, level=%d" on 0xc0087102.
// value == -1 resets/leaves (RemoveTidTask, RtgSched::ResetQos pass SetQos(tid,-1,0)).
#define FL_QOS_LEGACY_TID 0xc0087102u
#define FL_QOS_LEGACY_PROC 0xc0087104u
#define FL_QOS_LEGACY_MAX_VALUE 9
enum { FL_QOS_APPLY = 1, FL_QOS_LEAVE, FL_QOS_GET, FL_QOS_FFRT_APPLY, FL_QOS_LEVELS = 7 };
enum { FL_QOS_PROFILES = 3, FL_QOS_HANDLE_BASE = 5 };
struct fl_qos_data {
    int32_t tid;
    uint32_t op, level;
    int32_t qos, fixed, dynamic;
    uint8_t tagged, pad[3];
};
_Static_assert(sizeof(struct fl_qos_data) == 28, "QosCtrlData layout");

struct fl_qos_task {
    uint64_t cref;
    unsigned thread;
    unsigned applied; // zero means no request, otherwise requested level + 1
};

static inline unsigned fl_qos_size(unsigned cmd) {
    return cmd == FL_QOS_BASIC ? 16 : cmd == FL_QOS_EXT ? 28 : 0;
}

struct fl_qos_legacy_arg {
    int32_t id;
    int32_t value;
};
_Static_assert(sizeof(struct fl_qos_legacy_arg) == 8, "legacy QoS wire size");

// Decode 8-byte legacy set into the existing fl_qos_control backend request.
// -1 -> LEAVE; 0..9 -> APPLY. Backend fl_lock_qos_apply accepts level <= 7 where
// level = requested = qos_level + 1, so levels 7..9 clamp to qos_level 6
// (highest supported normal bucket, never RT). Limit classes < -1 return -EINVAL.
static inline int fl_qos_legacy_wire(unsigned cmd, const struct fl_qos_legacy_arg *in,
                                    struct fl_qos_data *out) {
    if (cmd != FL_QOS_LEGACY_TID && cmd != FL_QOS_LEGACY_PROC)
        return -ENOTTY;
    if (!in || !out || in->id <= 0)
        return -EINVAL;
    if (in->value < -1 || in->value > FL_QOS_LEGACY_MAX_VALUE)
        return -EINVAL;
    *out = (struct fl_qos_data){0};
    out->tid = in->id;
    out->op = in->value == -1 ? FL_QOS_LEAVE : FL_QOS_APPLY;
    out->level = in->value < 0 ? 0u : (uint32_t)(in->value > 6 ? 6 : in->value);
    return 0;
}

// The guest gate owns slot lifetime. The PAL commits both the Zircon profile
// and the lock priority or returns an error without changing either.
// Same ownership test as Starnix is_euid_friendly_with. Cross-UID
// scheduling requires the caller's effective CAP_SYS_NICE.
static inline int fl_qos_remote_allowed(unsigned uid, unsigned target_euid,
                                        unsigned target_ruid, unsigned capable) {
    return capable || uid == target_euid || uid == target_ruid;
}

typedef int (*fl_qos_apply_fn)(unsigned long long, unsigned, unsigned, unsigned);
static inline int fl_qos_control(struct fl_qos_task *task, struct fl_qos_data *arg,
                                const unsigned *profiles, fl_qos_apply_fn apply) {
    if (!task)
        return -ESRCH;
    if (!task->thread || !task->cref)
        return -EAGAIN;
    if (arg->op == FL_QOS_GET) {
        arg->qos = arg->fixed = (int)task->applied - 1;
        arg->dynamic = -1;
        arg->tagged = 0;
        arg->pad[0] = arg->pad[1] = arg->pad[2] = 0;
        return 0;
    }
    // Commercial libffrt.so FFRTQosApplyForOther selects type 4 on the
    // early worker path (0x4fe80, 0x63fb8). It passes the same tid and
    // level as type 1. Limit this extension to the 28-byte wire format.
    int setting = arg->op == FL_QOS_APPLY || arg->op == FL_QOS_FFRT_APPLY;
    if (arg->op != FL_QOS_LEAVE && (!setting || arg->level >= FL_QOS_LEVELS))
        return -EINVAL;
    unsigned requested = setting ? arg->level + 1 : 0;
    // qos_policy.cpp normal classes use nice 10, 5, 0. Higher classes
    // retain their relative lock order but never grant a CPU boost or RT.
    unsigned bucket = requested && requested <= 2 ? requested - 1 : 2;
    if (!profiles[bucket])
        return -EOPNOTSUPP;
    int rc = apply(task->cref, task->thread, profiles[bucket], requested);
    if (!rc)
        task->applied = requested;
    return rc;
}
