#pragma once
#include <stdint.h>
#include <stddef.h>

enum { SNAP_COPY, SNAP_PARAMETER, SNAP_DISK, SNAP_LOW, SNAP_PRIVATE, SNAP_SEALED, SNAP_STACK, SNAP_FILE, SNAP_RO_HANDLE };
struct segment {
    unsigned area, perms, shared;
    size_t offset, size, data;
};

// Only the immutable main executable and interpreter. Bound the scan
// independently of the size of the surrounding reserved VMAR.
static inline int fork_image_pages(struct segment m, size_t size) {
    return m.area < 2 && (m.perms == 1 || m.perms == 5) &&
           (m.shared == SNAP_COPY || m.shared == SNAP_DISK) && size && size <= (4UL << 20);
}

enum { FORK_MAP_BATCH = 32 };
struct fork_map_time {
    int64_t start, batch_start, batch_ns, item_ns, prepare_ns, map_ns, finish_ns;
    unsigned batches, slow_batches, slow_items, first, count, index;
    struct segment item;
};

static inline void fork_map_record(struct fork_map_time *t, unsigned i, unsigned total,
                                   struct segment m, int64_t prepared, int64_t mapped, int64_t end) {
    int64_t elapsed = end - t->start;
    if (elapsed >= 1000000)
        ++t->slow_items;
    if (!i || elapsed > t->item_ns) {
        t->item = m;
        t->index = i;
        t->item_ns = elapsed;
        t->prepare_ns = prepared - t->start;
        t->map_ns = mapped - prepared;
        t->finish_ns = end - mapped;
    }
    if ((i + 1) % FORK_MAP_BATCH == 0 || i + 1 == total) {
        int64_t span = end - t->batch_start;
        if (span >= 5000000)
            ++t->slow_batches;
        if (!t->batches || span > t->batch_ns) {
            t->batch_ns = span;
            t->count = i % FORK_MAP_BATCH + 1;
            t->first = i + 1 - t->count;
        }
        ++t->batches;
        t->batch_start = end;
    }
    t->start = end;
}
