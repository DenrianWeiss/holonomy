// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <errno.h>
#include "hdf-kevent.h"
// Trusted launcher to registry. No user pointers, handles or Linux file ids.
enum { VI_STARTUP = 8, VI_MAX = 3, VI_QUEUE = 256, VI_BATCH = 32, VI_INPUT_GID = 6696,
       VI_MT_SLOTS = 64, VI_MT_VALUES = 16 };
struct vi_code { uint16_t type, code; int32_t value; };
struct vi_packet { unsigned index; struct vi_code event; int64_t ingress_ns; };
// Preserve event spacing across socket congestion and delayed hub dispatch.
static inline int64_t vi_ingress_time(int64_t stamp, int64_t mono, int64_t clock_ns) {
    if (stamp <= 0 || stamp > mono)
        return clock_ns;
    int64_t age = mono - stamp;
    return age <= clock_ns ? clock_ns - age : 0;
}
struct vi_event { int64_t sec, usec; struct vi_code event; };
_Static_assert(sizeof(struct vi_event) == 24, "ARM64 evdev time64");
struct vi_abs { int32_t value, min, max, fuzz, flat, resolution; };
struct vi_caps {
    char name[129];
    uint16_t id[4];
    uint32_t properties, types, source;
    uint8_t keys[96], rel[2], abs[8], pressed[96];
    struct vi_abs axes[64];
    int32_t slots[VI_MT_SLOTS][VI_MT_VALUES];
};
struct vi_board { unsigned count; struct vi_caps device[VI_MAX]; };
static inline int vi_mt_init(struct vi_caps *d) {
    if (!(d->abs[0x2f / 8] & (1u << (0x2f % 8))))
        return 0;
    struct vi_abs *slot = &d->axes[0x2f];
    if (slot->min || slot->max < 0 || slot->max >= VI_MT_SLOTS)
        return -1;
    for (unsigned i = 0; i <= (unsigned)slot->max; ++i)
        d->slots[i][0x39 - 0x30] = -1;
    return 0;
}
static inline int vi_mt_values(const struct vi_caps *d, unsigned code, int32_t *out, unsigned n) {
    if (code < 0x30 || code > 0x3f || !(d->abs[0x2f / 8] & (1u << (0x2f % 8))))
        return -EINVAL;
    unsigned slots = (unsigned)d->axes[0x2f].max + 1;
    if (n > slots)
        n = slots;
    for (unsigned i = 0; i < n; ++i)
        out[i] = d->slots[i][code - 0x30];
    return (int)n;
}
enum vi_op { VI_COUNT, VI_OPEN, VI_CLOSE, VI_CAPS, VI_READ, VI_CLOCK, VI_GRAB, VI_REVOKE,
    VI_HDF_ENUM, VI_HDF_LISTEN, VI_HDF_POWER, VI_HDF_PEEK, VI_HDF_COMMIT,
    VI_HK_ACK, VI_HK_SEND, VI_HK_IDLE, VI_SYS_CAPS };
enum { VI_HDF_FLAG = 0x100, VI_KEVENT = VI_MAX + 1 };
struct vi_reply {
    unsigned txid;
    int status;
    union {
        struct hk_event kevent;
        struct vi_caps caps;
        struct vi_event events[VI_BATCH];
        struct vi_event frame[VI_QUEUE];
    };
};
