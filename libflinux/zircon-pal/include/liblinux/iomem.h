// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <zircon/types.h>

// Supervisor only. Each provider owns an entire page-aligned VMO.
// Reserved RAM is unavailable until released by the FDT hot-add callback.
enum fl_memory_kind { FL_IO_MEMORY, FL_RESERVED_RAM };
int fl_memory_register(uint64_t first_pfn, zx_handle_t vmo, unsigned prot, enum fl_memory_kind kind);
int fl_memory_unregister(uint64_t first_pfn);
int fl_memory_enable(uint64_t first_pfn, uint64_t end_pfn);
void liblinux_pal_mem_enable_rsv_mem(unsigned long, unsigned long);
void *liblinux_pal_vm_prepare(unsigned long, unsigned long, unsigned long, unsigned);
int liblinux_pal_vm_mmap(unsigned long, unsigned long, unsigned long, unsigned long, unsigned);
int liblinux_pal_vm_mmap_batch(void *, unsigned, unsigned long, unsigned long, unsigned);
int liblinux_pal_vm_unmap(const void *);
int liblinux_pal_vm_unpopulate(void *, unsigned long);
int liblinux_pal_vm_zap(unsigned long, unsigned long, unsigned);
void *liblinux_pal_ioremap_ex(unsigned long, unsigned long, unsigned long, unsigned, const void *);
void *liblinux_pal_ioremap(unsigned long, unsigned long, unsigned long, const void *);
void *liblinux_pal_vmalloc_range_ex(unsigned long, unsigned long, unsigned long, unsigned long,
                                    unsigned long, unsigned long, const void *);
void liblinux_pal_vfree(const void *);
unsigned long liblinux_pal_vmalloc_nr_pages(void);
int liblinux_pal_get_vmalloc_info(unsigned long, unsigned long *, unsigned long *);
int liblinux_pal_check_vmalloc_size(void *, unsigned long);
int liblinux_pal_remap_vmalloc_range(unsigned long long, unsigned long, unsigned long,
                                     unsigned long, unsigned long, unsigned);
