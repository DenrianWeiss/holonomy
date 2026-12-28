// SPDX-License-Identifier: GPL-2.0-only
#pragma once
struct liblinux_vmemmap_info {
    unsigned long long page_addr, page_size, vmemmap_start, vmemmap_size;
    unsigned flags;
};
_Static_assert(sizeof(struct liblinux_vmemmap_info) == 40, "liblinux ARM64 vmemmap");
int liblinux_pal_iofast_page_info_init(unsigned long, unsigned long, unsigned);
int liblinux_pal_vmemmap_init(struct liblinux_vmemmap_info *);
int liblinux_pal_page_alloc_populate(const void *, unsigned long);
int liblinux_pal_page_alloc_unpopulate(const void *, unsigned long);
int liblinux_vmemmap_pg_populate(void *, unsigned long);
int liblinux_vmemmap_pg_unpopulate(void *, unsigned long);
int fl_vmemmap_pool_range(unsigned long, unsigned long, int);
