// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "package-shards.h"
extern zx_handle_t guest_packages[FL_PACKAGE_HANDLES];
static int package_copy(zx_handle_t, uint64_t, size_t, void *);

// Only the integrated launcher owns the table. Never read from the disk
// worker itself: it must be free to service the resulting page faults.
enum { AUDIT_BYTES = 16384 };
static struct {
    uint64_t disk;
    unsigned shard, stage;
} audit_slots[FL_STREAMS];

static void audit_register(unsigned shard, uint32_t physical, uint32_t blocks,
                           uint32_t logical, uint64_t length) {
    uint64_t begin = (uint64_t)physical << 12, file = (uint64_t)logical << 12;
    uint64_t band = 1UL << 24;
    uint64_t at = ((begin + AUDIT_BYTES/2 + band-1) & ~(band-1)) - AUDIT_BYTES/2;
    for (; at + AUDIT_BYTES <= begin + ((uint64_t)blocks << 12) &&
           file + (at - begin) + AUDIT_BYTES <= length; at += band) {
        unsigned slot = package_stream(at) - FL_PACKAGE_SHARDS;
        if (!audit_slots[slot].disk) {
            audit_slots[slot].disk = at;
            audit_slots[slot].shard = shard;
        }
    }
}

unsigned pager_hinted_slots(void);
unsigned pager_reclaimed_slots(void);
void package_audit(unsigned tick) {
    unsigned mask = pager_hinted_slots();
    static unsigned observed, verified;
    static unsigned windows[FL_STREAMS];
    unsigned pending = pager_reclaimed_slots() & ~verified;
    if (observed != mask) {
        char msg[80];
        snprintf(msg, sizeof msg, "FL_PACKAGE_HINT t=%u mask=%x\n", tick, mask);
        zx_debug_write(msg, strlen(msg));
        observed = mask;
    }
    static unsigned char sample[AUDIT_BYTES], reference[AUDIT_BYTES];
    for (unsigned i = 0; i < FL_STREAMS; ++i) {
        uint64_t at = audit_slots[i].disk;
        unsigned stage = audit_slots[i].stage;
        unsigned window = package_window(i);
        int rotated = stage && window != windows[i];
        int recheck = (pending & (1u << i)) && stage;
        if (!at || (stage == 2 && !recheck && !rotated))
            continue;
        zx_handle_t stream = guest_packages[FL_PACKAGE_SHARDS + i];
        if (!stream || (stage && !rotated && !recheck && !(mask & (1u << i))))
            continue;
        zx_handle_t stable = guest_packages[audit_slots[i].shard];
        int route = package_copy(stable, at, sizeof sample, sample);
        int match = route && !zx_vmo_read(stable, reference, at, sizeof reference) &&
                    !memcmp(reference, sample, sizeof sample);
        unsigned long sum = 14695981039346656037UL;
        for (unsigned j = 0; j < sizeof sample; ++j)
            sum = (sum ^ sample[j]) * 1099511628211UL;
        char msg[160];
        if (!stage)
            windows[i] = window;
        if (rotated) {
            snprintf(msg, sizeof msg, "FL_STREAM_WINDOW_CHECK t=%u slot=%u left=%u route=%d match=%d sum=%lu\n",
                     tick, i, window + 1, route, match, sum);
            zx_debug_write(msg, strlen(msg));
            windows[i] = window;
            if (stage == 2 && !recheck)
                continue;
        }
        if (recheck) {
            snprintf(msg, sizeof msg, "FL_STREAM_AUDIT t=%u slot=%u route=%d match=%d sum=%lu\n",
                     tick, i, route, match, sum);
            zx_debug_write(msg, strlen(msg));
            if (route == 2 && match)
                verified |= 1u << i;
            if (stage == 2 || !(mask & (1u << i)))
                continue;
        }
        snprintf(msg, sizeof msg,
                 "FL_PACKAGE_AUDIT t=%u slot=%u disk=%lu retired=%u route=%d match=%d sum=%lu\n",
                 tick, i, at, stage, route, match, sum);
        zx_debug_write(msg, strlen(msg));
        audit_slots[i].stage = stage + 1;
    }
}
