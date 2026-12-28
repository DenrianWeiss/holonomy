// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>

// Linux arm64 statfs and statfs64 have the same layout.
struct guest_statfs {
    uint64_t type, bsize, blocks, bfree, bavail, files, ffree;
    uint32_t fsid[2];
    uint64_t namelen, frsize, flags, spare[4];
};
_Static_assert(sizeof(struct guest_statfs) == 120 && offsetof(struct guest_statfs, flags) == 80,
               "arm64 statfs layout");
static inline uint64_t fs_pages(uint64_t bytes) { return bytes / 4096 + !!(bytes % 4096); }
static inline int fs_pool_needs_growth(uint64_t pages, uint64_t capacity, uint64_t added,
                                       const long *free_pages) {
    if (pages < 4096 || pages > capacity)
        return 0;
    if (free_pages)
        return __atomic_load_n(free_pages, __ATOMIC_RELAXED) < 4096;
    return added / 2 < pages;
}
static inline struct guest_statfs fs_info(uint64_t type, uint64_t capacity, uint64_t used,
                                          uint64_t slots, uint64_t count, int ro) {
    uint64_t free_pages = !ro && capacity > used ? capacity - used : 0;
    return (struct guest_statfs){.type = type,
                                 .bsize = 4096,
                                 .blocks = capacity,
                                 .bfree = free_pages,
                                 .bavail = free_pages,
                                 .files = slots,
                                 .ffree = !ro && slots > count ? slots - count : 0,
                                 .namelen = 255,
                                 .frsize = 4096,
                                 .flags = 0x20u | (ro ? 1u : 0u)};
}
static inline int fs_can_grow(const struct guest_statfs *info, uint64_t old_size, uint64_t size) {
    return size <= old_size || fs_pages(size) - fs_pages(old_size) <= info->bavail;
}
