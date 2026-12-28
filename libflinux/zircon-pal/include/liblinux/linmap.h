// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <zircon/types.h>
struct liblinux_change_secmem_linmap_attr_batch {
    union { unsigned long long pa; struct page *pg; } u;
    unsigned long len;
};
_Static_assert(sizeof(struct liblinux_change_secmem_linmap_attr_batch) == 16, "ARM64 secpage ABI");
// The platform transfers an exclusive, fixed-size VMO on success. It must
// quiesce users before changes and remains responsible for device isolation.
int fl_linmap_open(unsigned long long, zx_handle_t, uintptr_t *);
int fl_linmap_close(uintptr_t);
int fl_linmap_policy(uintptr_t, unsigned *);
int fl_linmap_change(const struct liblinux_change_secmem_linmap_attr_batch *,
                     unsigned long, uintptr_t, unsigned);
void liblinux_pal_change_secpage_range(unsigned long long, unsigned long, unsigned long, unsigned);
void liblinux_pal_change_secpage_range_batch(const struct liblinux_change_secmem_linmap_attr_batch *,
                                             unsigned long, unsigned);
int fl_cache_range(unsigned, uintptr_t, uintptr_t);
void liblinux_pal_flush_cache_range(unsigned, unsigned long, unsigned long);
