// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

// Linux LMK adj tiers driven by host Zircon MemFree (unreclaimable anonymous
// VMO pages starve PMM before reclaimable file pages reach zero).
static inline int lmk_tier_min_adj(uint64_t free_bytes) {
    if (free_bytes >= (1024ULL << 20))
        return -1;
    if (free_bytes >= (768ULL << 20))
        return 700;
    if (free_bytes >= (512ULL << 20))
        return 300;
    if (free_bytes >= (256ULL << 20))
        return 100;
    return 0;
}

static inline int lmk_score_eligible(int score, unsigned uid, int min_adj) {
    if (min_adj < 0 || score < 0)
        return 0;
    if (min_adj > 0)
        return score >= min_adj;
    // Emergency tier still protects default-score (0) native daemons.
    return score >= 200 || uid >= 10000;
}

static inline int lmk_prefer(int score, unsigned uid, int best_score, unsigned best_uid) {
    if (score != best_score)
        return score > best_score;
    int app = uid >= 10000, bapp = best_uid >= 10000;
    return app && !bapp;
}

static inline uint64_t lmk_ticket(unsigned pid, unsigned generation) {
    return ((uint64_t)generation << 32) | pid;
}

// The old 1.5 s scan and 2.5 s cooldown allowed just one reclaim every
// three seconds even when PMM was already refusing page allocations.
static inline int64_t lmk_cooldown_ns(uint64_t free_bytes) {
    return free_bytes < (128ULL << 20) ? 500000000LL : 2500000000LL;
}
