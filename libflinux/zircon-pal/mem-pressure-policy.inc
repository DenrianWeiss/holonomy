// SPDX-License-Identifier: GPL-2.0-only
// Bytes, milliseconds and 4 KiB pages. Only the background worker mutates p.
#include <stdint.h>
#define FL_SHRINK_FREE_TRIGGER_BYTES (1536ULL << 20)
#define FL_SHRINK_FREE_RECOVER_BYTES (2560ULL << 20)
#define FL_SHRINK_EMERGENCY_BYTES (512ULL << 20)
#define FL_SHRINK_TARGET_MIN_PAGES (16384U)
#define FL_SHRINK_TARGET_MAX_PAGES (65536U)

struct fl_shrink_policy {
    uint64_t last_free;
    unsigned target_pages, low_samples, in_round, misses;
};

static void fl_shrink_policy_init(struct fl_shrink_policy *p) {
    *p = (struct fl_shrink_policy){.target_pages = FL_SHRINK_TARGET_MIN_PAGES};
}

// An eviction candidate is not a page immediately available to brd.
// Limit credit for cache admission. Normal scans still use total availability.
static inline uint64_t fl_cache_headroom(uint64_t free_bytes, uint64_t reclaim) {
    uint64_t credit = reclaim < free_bytes ? reclaim : free_bytes;
    return credit > UINT64_MAX - free_bytes ? UINT64_MAX : free_bytes + credit;
}
static inline unsigned fl_idle_target(uint64_t free_bytes) {
    if (free_bytes >= FL_SHRINK_EMERGENCY_BYTES)
        return 0;
    uint64_t pages = (FL_SHRINK_EMERGENCY_BYTES - free_bytes) >> 12;
    return pages > FL_SHRINK_TARGET_MIN_PAGES ? FL_SHRINK_TARGET_MIN_PAGES : (unsigned)pages;
}

// In r64 a 76-page net release on a 16384-page request was followed by
// a drop from 262 to 49 MiB in a second. A small partial release cannot
// justify waiting for the next full drain period. Verify physical memory
// again before acting because other allocators and pager trims can race us.
static inline int fl_idle_shortfall(unsigned target, unsigned released) {
    return target && released < target - target / 4;
}

// A pool miss followed by a low physical watermark means the pager
// estimate is no longer keeping pace. Allow a bounded clean-file scan
// even with ample estimated reclaim. Never scan again on a stale miss.
struct fl_idle_pressure {
    uint64_t scan_after_ns;
    unsigned exhausted;
};
static inline int fl_idle_scan_due(struct fl_idle_pressure *p, uint64_t free_bytes,
                                   uint64_t now_ns) {
    if (free_bytes >= FL_SHRINK_EMERGENCY_BYTES)
        p->exhausted = 0;
    if (!p->exhausted || free_bytes >= (448ULL << 20) || now_ns < p->scan_after_ns)
        return 0;
    p->exhausted = 0;
    return 1;
}
static inline void fl_idle_scan_done(struct fl_idle_pressure *p, uint64_t now_ns,
                                    unsigned long released) {
    p->scan_after_ns = now_ns + (released >= FL_SHRINK_TARGET_MIN_PAGES / 2 ?
                                  1000000000ULL : 12000000000ULL);
}

static unsigned fl_shrink_poll_ms(uint64_t available) {
    if (available < FL_SHRINK_EMERGENCY_BYTES)
        return 250;
    if (available < FL_SHRINK_FREE_TRIGGER_BYTES)
        return 500;
    return available < FL_SHRINK_FREE_RECOVER_BYTES ? 1000 : 3000;
}

static unsigned fl_shrink_policy_should_run(struct fl_shrink_policy *p,
                                            uint64_t free_bytes,
                                            uint64_t reclaim_vmo_bytes) {
    if (p->in_round)
        return 0;
    // Judge pressure by available memory (bare free + Zircon reclaimable VMO
    // bytes, saturating on overflow). Zircon holds bare free near its low
    // watermark even when several GiB of reclaimable VMO pages are available.
    uint64_t avail = reclaim_vmo_bytes > UINT64_MAX - free_bytes ?
        UINT64_MAX : free_bytes + reclaim_vmo_bytes;
    uint64_t prev = p->last_free;
    p->last_free = avail;
    if (avail >= FL_SHRINK_FREE_TRIGGER_BYTES) {
        p->low_samples = p->misses = 0;
        p->target_pages = FL_SHRINK_TARGET_MIN_PAGES;
        return 0;
    }
    // Pager inventory is only a hint. If available memory keeps dropping, do
    // not wait for all clean VMOs to be evicted before reclaiming cache.
    if (avail >= FL_SHRINK_EMERGENCY_BYTES) {
        if (prev && avail >= prev && reclaim_vmo_bytes >= FL_SHRINK_EMERGENCY_BYTES) {
            p->low_samples = 0;
            return 0;
        }
        if (++p->low_samples < 2 && (prev <= avail || prev - avail < (128ULL << 20)))
            return 0;
    }
    if (avail < FL_SHRINK_EMERGENCY_BYTES)
        p->target_pages = FL_SHRINK_TARGET_MAX_PAGES;
    p->in_round = 1;
    return 1;
}

// A Linux shrinker may count objects, not physical pages. Use the PAL's
// net page change to size the remaining scan, even if allocation raced it.
static unsigned fl_shrink_remaining(unsigned target, uint64_t before, uint64_t after) {
    if (after >= before)
        return target;
    return before - after >= target ? 0 : target - (unsigned)(before - after);
}

static unsigned fl_shrink_policy_finish(struct fl_shrink_policy *p,
                                        uint64_t free_before, uint64_t free_after,
                                        unsigned long reclaimed_pages) {
    p->in_round = p->low_samples = 0;
    p->last_free = free_after;
    unsigned poll = fl_shrink_poll_ms(free_after);
    if (free_after >= FL_SHRINK_FREE_TRIGGER_BYTES) {
        p->target_pages = FL_SHRINK_TARGET_MIN_PAGES;
        p->misses = 0;
        return poll;
    }
    if (free_after > free_before || reclaimed_pages >= FL_SHRINK_TARGET_MIN_PAGES / 2) {
        p->misses = 0;
        if (p->target_pages < FL_SHRINK_TARGET_MAX_PAGES)
            p->target_pages *= 2;
        return poll;
    }
    // Avoid repeatedly walking a busy filesystem if there is no clean
    // page cache to release. Never sleep through a multi-second burst.
    if (p->misses < 2)
        ++p->misses;
    return poll << p->misses;
}
