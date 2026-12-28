// SPDX-License-Identifier: GPL-2.0-only
// Included only by the integrated native volume. native_gfp.c allocates a
// vector of at most 16 blocks of the requested order on each extension.
// These are ordinary reclaimable buddy pages, never reserved per file.
enum { VOL_BUDDY_FLOOR = 4096, VOL_POOL_MAX = 32768 };

// Bulk write/readback and tree construction are separate RPCs. Do not
// discard the clean data in between while there is room for a cache.
// This is a hint only. The allocator and emergency scans stay independent.
static int volume_keep_bulk(uint64_t free_bytes, zx_time_t now, zx_time_t last) {
    return free_bytes >= FL_SHRINK_EMERGENCY_BYTES + (256ULL << 20) &&
           last > 0 && now >= last && now - last < 12000000000LL;
}

static unsigned long volume_pool_target(unsigned op, uint64_t bytes) {
    // A verity build reads the whole data range, even when issued as one
    // ioctl. Ignore tiny reads and leave small hot inodes to the allocator.
    if (op == 2)
        return VOL_BUDDY_FLOOR;
    if (bytes < 65536)
        return 0;
    uint64_t pages = fs_pages(bytes);
    if (op == 3 && pages > 2048)
        pages = 2048;
    return VOL_BUDDY_FLOOR + (pages > VOL_POOL_MAX ? VOL_POOL_MAX : pages);
}

static unsigned long volume_pool_budget(uint64_t available, unsigned op) {
    // Avoid racing the pressure worker to refill the zone it just drained.
    // Keep a 32 MiB guard above the normal shrink threshold for reads.
    if (available < FL_SHRINK_EMERGENCY_BYTES)
        return 0;
    // brd allocates the backing pages synchronously inside submit_bio.
    // A full writeback window alone consumes the old 4096-page floor.
    // Grow by at most one window, never spending the emergency reserve.
    if (op == 4) {
        uint64_t spare = (available - FL_SHRINK_EMERGENCY_BYTES) >> 12;
        return spare < VOL_BUDDY_FLOOR ? (unsigned long)spare : VOL_BUDDY_FLOOR;
    }
    if (available < FL_SHRINK_FREE_TRIGGER_BYTES + (32ULL << 20))
        return op == 2 ? 1024 : 0;
    unsigned long spare = (available - FL_SHRINK_FREE_TRIGGER_BYTES) >> 12;
    unsigned long limit = op == 8 || op == 10 ? VOL_POOL_MAX : 8192;
    return spare < limit ? spare : limit;
}

// Called with grow_file_pool_lock held. Failures only forgo the optimization.
// The kernel continues to perform normal allocation and all native checks.
static void volume_pool_extend(unsigned op, uint64_t bytes) {
    unsigned long target = volume_pool_target(op, bytes);
    if (!target || !buddy_free_pages)
        return;
    long initial = __atomic_load_n(buddy_free_pages, __ATOMIC_RELAXED);
    if (initial < 0 || (unsigned long)initial >= target)
        return;
    uint64_t free_bytes;
    if (fl_core_mem_reclaim_stats(&free_bytes, NULL))
        return;
    unsigned long budget = volume_pool_budget(free_bytes, op);
    if (!budget)
        return;
    // When a full window is already below its writeback watermark, cover
    // both brd's backing pages and the next page-cache window in one PAL
    // vector. Even an exact multiple ending here leaves only reclaimable
    // buddy pages. Do not cross the normal shrink guard for this lookahead.
    if (op == 4 && bytes == (VOL_BUDDY_FLOOR * 4096ULL) &&
        free_bytes >= FL_SHRINK_FREE_TRIGGER_BYTES + (64ULL << 20)) {
        target += VOL_BUDDY_FLOOR;
        budget += VOL_BUDDY_FLOOR;
    }
    zx_time_t start = zx_clock_get_monotonic();
    unsigned long grown = 0;
    int order = 9;
    unsigned tries = 0;
    while (tries < 8 && grown < budget) {
        long current = __atomic_load_n(buddy_free_pages, __ATOMIC_RELAXED);
        if (current < 0 || (unsigned long)current >= target)
            break;
        // Retain a batch of spare pages for subsequent small requests.
        unsigned long want = target - current;
        if (op != 4 && want < 2048)
            want = 2048;
        // Use the smallest single power-of-two vector covering writeback.
        // Rounding to a multiple of 512 instead could split 2560 pages
        // into two calls and miss the watermark after a slow first call.
        if (op == 4) {
            unsigned long vector = 512;
            while (vector < want && vector < budget)
                vector <<= 1;
            want = vector;
        }
        if (want > budget - grown)
            want = budget - grown;
        while (order >= 5 && (16UL << order) > want)
            --order;
        if (order < 5)
            break;
        ++tries;
        unsigned long pages = fs.try_to_free_pages(NULL, order, 0xcc0, NULL);
        added_pages += pages;
        grown += pages;
        // Fragmented PAL pools can still supply smaller blocks.
        if (pages < (16UL << order))
            --order;
        if (zx_clock_get_monotonic() - start >= 20000000)
            break;
    }
    static unsigned samples;
    unsigned n = ++samples;
    long long ms = (zx_clock_get_monotonic() - start) / 1000000;
    if (n <= 4 || !(n & (n - 1)) || ms >= 100 || (op != 2 && bytes >= (8ULL << 20))) {
        char line[208];
        int len = snprintf(line, sizeof line,
            "FL_VOL_GROW op=%u size=%llu free_mib=%llu before=%ld target=%lu added=%lu tries=%u ms=%lld n=%u\n",
            op, (unsigned long long)bytes, (unsigned long long)(free_bytes >> 20),
            initial, target, grown, tries, ms, n);
        if (len > 0 && (size_t)len < sizeof line)
            zx_debug_write(line, (size_t)len);
    }
}
