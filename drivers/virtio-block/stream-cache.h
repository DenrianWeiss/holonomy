// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "package-shards.h"

// Owned solely by the disk worker. Retirement is non-destructive: retire()
// hints DONT_NEED for clean pages without truncating the VMO or disabling
// future page fault service. bytes[] tracks supplied-since-trim charge.
enum { STREAM_BUDGET = 2048u << 20, STREAM_MIN = 8u << 20 };
struct stream_cache {
    uint64_t total, supplied, retired, sequence;
    uint64_t bytes[FL_STREAMS], used[FL_STREAMS];
    unsigned drops, retired_mask;
    int error;
};

// Called on the same worker as page supply, including when pressure rises
// after the initial sequential scan and no new stream faults are generated.
static inline void stream_trim(struct stream_cache *c, unsigned active, uint64_t budget,
                               int (*retire)(unsigned)) {
    if (c->error || c->total <= budget)
        return;
    unsigned victim = FL_STREAMS;
    for (unsigned i = 0; i < FL_STREAMS; ++i) {
        if (i == active || c->bytes[i] < STREAM_MIN)
            continue;
        if (victim == FL_STREAMS || c->used[i] < c->used[victim])
            victim = i;
    }
    if (victim == FL_STREAMS)
        return;
    c->error = retire(victim);
    if (!c->error) {
        ++c->drops;
        c->retired_mask |= 1u << victim;
        c->total -= c->bytes[victim];
        c->retired += c->bytes[victim];
        c->bytes[victim] = 0;
    }
}

static inline void stream_account(struct stream_cache *c, unsigned slot, size_t n,
                                  int (*retire)(unsigned)) {
    if (slot >= FL_STREAMS || !n || c->error)
        return;
    c->used[slot] = ++c->sequence;
    c->supplied += n;
    c->bytes[slot] += n;
    c->total += n;
    if (c->total <= STREAM_BUDGET)
        return;
    // At most one eviction per supply. Avoid interrupting the current request.
    stream_trim(c, slot, STREAM_BUDGET, retire);
}
