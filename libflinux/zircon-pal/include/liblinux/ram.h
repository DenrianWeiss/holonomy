// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>
// Layout from arch/liblinux/include/liblinux/pal.h.
struct liblinux_page_allocator {
	void (*destroy)(const struct liblinux_page_allocator *_allocator);
	int (*extend)(const struct liblinux_page_allocator *_allocator,
		      unsigned int order, unsigned long *rvaddr, int recaim);
	void *(*alloc)(const struct liblinux_page_allocator *_allocator,
		       unsigned int order, unsigned long long *phys);
	void (*free)(const struct liblinux_page_allocator *_allocator,
		     unsigned long vaddr, unsigned int order);
	int (*shrink)(const struct liblinux_page_allocator *_allocator,
		     unsigned long vaddr, unsigned long long paddr, unsigned long size);
	int (*extend_ex)(const struct liblinux_page_allocator *_allocator,
			 unsigned int order, unsigned long *rvaddr, int recaim);
	int (*extend_exact)(const struct liblinux_page_allocator *_allocator,
			    unsigned long size, unsigned long *rvaddr, int recaim);
	void *(*alloc_exact)(const struct liblinux_page_allocator *_allocator,
			     unsigned long size, unsigned long long *phys);
	void (*free_exact)(const struct liblinux_page_allocator *_allocator,
			   unsigned long vaddr, unsigned long size);
	int (*extend_alloc)(const struct liblinux_page_allocator *_allocator,
			    unsigned int extend_order, unsigned int alloc_order,
			    unsigned long *rvaddr, int flags);
	int (*extend_alloc_exact)(const struct liblinux_page_allocator *_allocator,
				  unsigned long extend_size, unsigned long alloc_size,
				  unsigned long *rvaddr, int flags);
	int (*should_reclaim)(void);
};

struct liblinux_pool_base {
	unsigned long kmap_virt_start;
	unsigned long kmap_virt_end;
	unsigned long long phys_offset;
	unsigned int page_sizeorder;
};

struct liblinux_ram_info {
	unsigned long long memstart;
	unsigned long long memend;
	unsigned long long total_ram;
};
_Static_assert(sizeof(struct liblinux_page_allocator) == 96, "ARM64 allocator ABI");
int fl_guest_ram_configure(unsigned long long, unsigned long);
int liblinux_pal_page_alloc_init(struct liblinux_pool_base *, struct liblinux_ram_info *);
struct liblinux_page_allocator *liblinux_pal_page_allocator_get(char *);
int lnxbase_iofast_alloc_pfn_v(unsigned, unsigned long long *, unsigned long, unsigned, unsigned *);
int lnxbase_iofast_free_pfn_v(unsigned long long *, unsigned);
int liblinux_va_to_pa(const void *, unsigned long long *);
struct lnxbase_iofast_compound_slot {
    unsigned order, max_blocks;
    unsigned long long *pa_array;
    unsigned alloc_blocks;
};
_Static_assert(sizeof(struct lnxbase_iofast_compound_slot) == 24, "ARM64 IOFAST slot");
int lnxbase_iofast_compound_alloc(unsigned, unsigned long, struct lnxbase_iofast_compound_slot *, unsigned);
int lnxbase_iofast_update_dev_reserve(unsigned long long);

#include <stdbool.h>
int liblinux_pal_cma_area_init(unsigned long, unsigned long, unsigned long, unsigned, const char *, bool);
int liblinux_pal_cma_alloc(unsigned, unsigned long, unsigned, bool, unsigned long *);
int liblinux_pal_cma_release(unsigned, unsigned long, unsigned long, unsigned long);

// ARM64 samples/ldk/ldk_stat.h. Match Linux atomic_long_t storage.
// Fields owned by the buddy, GPU and heap drivers must not be overwritten.
struct fl_ldk_stat {
    long dmaheap_free, buddy_dma_free, gpu_free, system_free_pages, cma_fast;
    long step_expected, step_current;
    long min_bytes, mid_bytes, high_bytes, lmk_bytes;
    long available_bytes, reclaim_available_bytes, stability_rollup;
};
_Static_assert(sizeof(struct fl_ldk_stat) == 112, "ARM64 LDK memory counters");
int fl_ldk_stat_bind(void *, unsigned long);

// sysload_detector/interface/sysload_detector_interface.h and
// mem_module/mem_detector.h. The consumer converts all 25 values from bytes.
enum {
    FL_SYSLOAD_MEM_SYSTEM = 0x80101,
    FL_PSI_SET_RAB_THRESHOLD = 0x200001,
    FL_SYS_MEM_TOTAL = 0, FL_SYS_MEM_FREE = 1, FL_SYS_MEM_AVAILABLE = 2,
    FL_SYS_CMA_TOTAL = 8, FL_SYS_CMA_USED = 9, FL_SYS_RECLAIM_AVAIL_BUFFER = 17,
    FL_SYS_MEMINFO_MAX = 25,
};
struct fl_system_meminfo {
    int32_t magic_size;
    uint32_t padding;
    uint64_t item_val[FL_SYS_MEMINFO_MAX];
};
_Static_assert(sizeof(struct fl_system_meminfo) == 208 &&
               offsetof(struct fl_system_meminfo, item_val) == 8, "ARM64 system_meminfo");
int liblinux_pal_query_process_detail_info(int, uint32_t, char *, size_t);
int liblinux_pal_query_kill_report_detail_info(int, uint32_t, char *, size_t);
int liblinux_pal_set_memleak_ctrl_threshold(uint32_t, uint32_t, uint32_t);
int fl_mem_reclaim_pressure(void);

// Non-compressed page extents from liblinux/pal.h.
int liblinux_pal_mem_swap_space_init(int, unsigned long, unsigned);
int liblinux_pal_mem_swap_space_deinit(int);
int liblinux_pal_mem_swap_alloc_extentid(int, int *);
int liblinux_pal_mem_swap_alloc_extentid_all(int, int *, int);
void liblinux_pal_mem_swap_free_extentid(int, int);
void liblinux_pal_mem_swap_free_extentid_all(int, int *, int);
int liblinux_pal_mem_swap_in_range(int, unsigned long *, int *, int, bool);
int liblinux_pal_mem_swap_out_range(int, unsigned long *, int *, int, bool);

struct liblinux_pal_sub_shrinker {
    unsigned long (*query)(void *);
    unsigned long (*shrink)(void *, int);
    void *priv;
};
void liblinux_pal_sub_shrinker_register(const struct liblinux_page_allocator *,
                                        struct liblinux_pal_sub_shrinker);
void liblinux_pal_sub_shrinker_unregister(const struct liblinux_page_allocator *,
                                          struct liblinux_pal_sub_shrinker);
unsigned long fl_reclaim_pages(const struct liblinux_page_allocator *, unsigned long);
