// SPDX-License-Identifier: GPL-2.0-only
#pragma once
struct fl_io_pages {
    unsigned long dma_buf, gpu;
};
int fl_io_usage(int pid, struct fl_io_pages *);
unsigned liblinux_pal_dmabuf_memcg_charge(unsigned long, int);
void liblinux_pal_dmabuf_memcg_uncharge(unsigned long, unsigned);
unsigned liblinux_pal_gpu_memcg_charge(unsigned long, int);
void liblinux_pal_gpu_memcg_uncharge(unsigned long, unsigned);

// One budget per guest address space. The owner keeps this object alive
// while any thread is bound. A fork copies limits only, never usage.
struct fl_mlock_budget {
    unsigned long limit, used;
};
void fl_mlock_bind(struct fl_mlock_budget *);
void fl_mlock_limit(struct fl_mlock_budget *, unsigned long);
int liblinux_pal_charge_mlock(unsigned long);
int liblinux_pal_uncharge_mlock(unsigned long);

// Supervisor callbacks. PIDs must be unique for the lifetime of this boot.
typedef int (*fl_pressure_fn)(int pid, unsigned long bytes, unsigned long limit);
int fl_dmabuf_monitor(int pid, fl_pressure_fn);
int liblinux_pal_ldk_dmabuf_process_thread_set(int, unsigned long);
int liblinux_pal_ldk_dmabuf_process_thread_get(int, unsigned long *);
int liblinux_pal_ldk_dmabuf_quickscan(void);
