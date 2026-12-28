// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <zircon/types.h>
struct fl_pfn_range {
    unsigned long long start, end;
};
struct fl_pfn_window {
    int pid;
    uint64_t vs_key, vr_key;
    unsigned long long first;
    size_t bytes;
    unsigned rights;
};
int fl_pfn_open(const struct fl_pfn_window *, zx_handle_t, zx_handle_t, uintptr_t *);
int fl_pfn_close(uintptr_t);
int liblinux_pal_remap_pa_range_batch_mm(unsigned long, const void *, unsigned, unsigned long,
                                         unsigned, unsigned long long, int *);
int liblinux_pal_remap_pa_range_batch_sp(unsigned long, const struct fl_pfn_range *, unsigned,
                                         unsigned long, unsigned, int, unsigned long long);
int liblinux_pal_remap_pfn_range(unsigned long, unsigned long, unsigned long, unsigned long, unsigned);
// Separate, empty user VMAR for VM_USERMAP aliases. Close with fl_pfn_close.
int fl_user_window_open(uint64_t key, zx_handle_t parent, size_t bytes, unsigned rights, uintptr_t *);
int fl_alias_user_vmo(uint64_t key, uintptr_t addr, zx_handle_t vmo, size_t offset,
                      size_t size, unsigned prot);
int liblinux_pal_vm_zap_ptes(unsigned long addr, unsigned long len, unsigned long long key);

// A supervisor-owned VMAR, scoped to this restricted-mode process.
struct pal_vm_info {
    unsigned long flags, length, low_limit, high_limit, align_mask, align_offset;
};
typedef int (*fl_vma_close_fn)(void *, int);
int fl_usermap_open(zx_handle_t, size_t, fl_vma_close_fn, uintptr_t *);
int fl_usermap_close(void);
unsigned long liblinux_pal_usermap_alloc_va(const struct pal_vm_info *);
unsigned long liblinux_pal_usermap_prepare(unsigned long, unsigned long, unsigned long, unsigned long, void **);
void __liblinux_assign_vma_info(void *, void *);
void liblinux_pal_usermap_finish(const void *, int);
int liblinux_pal_usermap_munmap(unsigned long, unsigned long);
void *liblinux_pal_find_vma_by_mm(unsigned long, unsigned long long);
void liblinux_pal_snapshot_revoked(char *, char *);
int fl_snapshot_revoked(void);
