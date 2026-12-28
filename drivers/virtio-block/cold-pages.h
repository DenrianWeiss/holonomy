// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stdatomic.h>

// Only whole MiB ranges of immutable package extents. No allocation or
// lock on the fault path. Refaulted bands get a longer grace period.
enum { COLD_SHIFT = 20, COLD_UNIT = 1u << COLD_SHIFT,
       COLD_SKIP = 0, COLD_UNREAD = 1, COLD_HINTED = 2, COLD_START = 3,
       COLD_GRACE = 5, COLD_REUSE_GRACE = 15, COLD_REUSED = 1 << 15, COLD_BATCH = 256 };
struct cold_pages {
    _Atomic unsigned short age[28 * 1024]; // three 4 GiB disks plus one 16 GiB disk
    _Atomic unsigned epoch;
    _Atomic unsigned refaults;
    unsigned cursor;
};

static inline void cold_include(struct cold_pages *p, uint64_t start, uint64_t bytes) {
    uint64_t limit = (uint64_t)(sizeof p->age / sizeof *p->age) << COLD_SHIFT;
    if (start > limit || bytes > limit - start)
        return;
    unsigned end = (start + bytes) >> COLD_SHIFT;
    for (unsigned i = (start + COLD_UNIT - 1) >> COLD_SHIFT; i < end; i++)
        atomic_store_explicit(&p->age[i], COLD_UNREAD, memory_order_relaxed);
}

static inline void cold_supply(struct cold_pages *p, uint64_t start, uint64_t bytes) {
    if (!bytes || start > UINT64_MAX - (bytes - 1))
        return;
    uint64_t end = (start + bytes - 1) >> COLD_SHIFT;
    if (end >= sizeof p->age / sizeof *p->age)
        return;
    unsigned now = COLD_START + atomic_load_explicit(&p->epoch, memory_order_relaxed);
    for (unsigned i = start >> COLD_SHIFT; i <= end; i++) {
        unsigned short old = atomic_load_explicit(&p->age[i], memory_order_relaxed);
        while (old != COLD_SKIP && (old & ~COLD_REUSED) != now) {
            unsigned next = now | ((old == COLD_HINTED || (old & COLD_REUSED)) ? COLD_REUSED : 0);
            if (atomic_compare_exchange_weak_explicit(&p->age[i], &old, next,
                                                       memory_order_relaxed, memory_order_relaxed)) {
                if (old == COLD_HINTED)
                    atomic_fetch_add_explicit(&p->refaults, 1, memory_order_relaxed);
                break;
            }
        }
    }
}

static inline unsigned cold_scan(struct cold_pages *p, unsigned epoch,
                                 int (*hint)(uint64_t, uint64_t)) {
    // Observation epochs are six seconds, with at most 300 per first boot.
    if (epoch > COLD_REUSED - 1 - COLD_START)
        return 0;
    atomic_store_explicit(&p->epoch, epoch, memory_order_relaxed);
    const unsigned count = sizeof p->age / sizeof *p->age;
    unsigned sent = 0;
    for (unsigned scanned = 0; scanned < count && sent < COLD_BATCH; ) {
        unsigned first = p->cursor, n = 0;
        while (first + n < count && n < 16 && sent + n < COLD_BATCH && scanned < count) {
            unsigned short age = atomic_load_explicit(&p->age[first + n], memory_order_relaxed);
            unsigned grace = (age & COLD_REUSED) ? COLD_REUSE_GRACE : COLD_GRACE;
            if (age < COLD_START || (age & ~COLD_REUSED) + grace > epoch + COLD_START ||
                !atomic_compare_exchange_strong_explicit(&p->age[first + n], &age, COLD_HINTED,
                                                         memory_order_relaxed, memory_order_relaxed))
                break;
            ++scanned;
            ++n;
        }
        if (!n)
            ++scanned;
        p->cursor = (first + (n ? n : 1)) % count;
        if (n) {
            if (hint((uint64_t)first << COLD_SHIFT, (uint64_t)n << COLD_SHIFT))
                break;
            sent += n;
        }
    }
    return sent;
}
