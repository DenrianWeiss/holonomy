// SPDX-License-Identifier: GPL-2.0-only
// Arena extents and oneway async_slots are indexed by their first unit.
// Record the receiving tid on each live extent so thread teardown reclaims
// only that thread's unfreed deliveries, never another thread's buffers.
static unsigned buffer_owners[BINDER_UNITS];

static void release_arena_unit(unsigned unit) {
    arena_free(&arena, (uintptr_t)unit * BINDER_UNIT);
    buffer_owners[unit] = 0;
    release_lease(&buffer_leases[unit]);
    async_free(unit);
}

static unsigned release_thread_buffers(unsigned tid) {
    unsigned freed = 0;
    if (!tid)
        return 0;
    for (unsigned i = 0; i < arena.limit; ++i) {
        if (buffer_owners[i] != tid)
            continue;
        release_arena_unit(i);
        ++freed;
    }
    return freed;
}

// Linux 6.6 BC_FREE_BUFFER skips an invalid or duplicate address and keeps
// consuming the write stream. Sample warnings to avoid log flooding and
// return only whether a live extent was released, never an ioctl error.
static int free_arena_buffer(uintptr_t ptr, unsigned pid) {
    if (!mapped || ptr < mapped || arena_free(&arena, ptr - mapped)) {
        static unsigned misses;
        unsigned n = ++misses;
        if (n <= 16 || !(n & (n - 1)))
            TRACE("FL_BINDER_FREE_MISS pid=%u tid=%u n=%u\n", pid, fl_signal_reader(), n);
        return 0;
    }
    unsigned unit = (ptr - mapped) / BINDER_UNIT;
    buffer_owners[unit] = 0;
    release_lease(&buffer_leases[unit]);
    async_free(unit);
    return 1;
}
