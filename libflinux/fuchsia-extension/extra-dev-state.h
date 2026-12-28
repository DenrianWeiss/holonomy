// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdatomic.h>
#include <stdint.h>
enum { FL_SPEC_DEV_SHARED_MAX = 128 };
// Shared device-node inode metadata published by mknodat. Lives inside
// task_table so every runner in the guest sees the same /dev nodes.
struct fl_spec_dev_rec {
    _Atomic unsigned live;
    unsigned mode, uid, gid, rdev, ino;
    char path[512];
    char label[256];
};
struct fl_extra_state {
    _Atomic uint32_t subscriptions[6];
    _Atomic uint32_t duration;
    // Atomic end time (ms), amplitude and frequency for the virtual actuator.
    _Atomic uint64_t motor;
    uint32_t spec_lock;
    _Atomic uint32_t spec_live_count, spec_non_dev_count;
    unsigned spec_ino_seed;
    struct fl_spec_dev_rec spec_dev[FL_SPEC_DEV_SHARED_MAX];
};
