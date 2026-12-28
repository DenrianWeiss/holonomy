// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

// A single VMAR keeps guest MAP_FIXED inside the reservation. The producer's
// RELRO base never moves. Leave at least one span for regular mappings below
// the brk midpoint and an equally sized second half for heap growth.
#define FL_ARENA_MAX (1UL << 37)
static inline int prelink_layout(uintptr_t root, size_t length, uintptr_t hint,
                                int (*reserve)(size_t, size_t, void *), void *context,
                                size_t *capacity, size_t *offset) {
    const size_t span = FL_PRELINK_SPAN;
    if ((hint & 4095) || hint < root || length < span || hint - root > length - span)
        return -22;
    const size_t relative = hint - root;
    // Prefer a full arena. If another VMAR occupies the unused tail, first
    // slide left, then try progressively smaller reservations. Never unmap
    // a neighbouring VMAR or try SPECIFIC_OVERWRITE in the root.
    for (size_t size = FL_ARENA_MAX; size >= 4 * span; size -= 2 * span) {
        for (size_t shift = 0; shift <= size / 2 - 2 * span && shift <= relative; shift += span) {
            size_t start = relative - shift;
            if (size > length - start)
                continue;
            int rc = reserve(start, size, context);
            if (!rc) {
                *capacity = size;
                *offset = shift;
                return 0;
            }
            if (rc != -12)
                return rc;
        }
    }
    return -12;
}
