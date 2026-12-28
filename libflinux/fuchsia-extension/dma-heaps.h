// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// One registry for devtmpfs enumeration and ioctl dispatch. A platform
// provider owns allocation for these names and must import the resulting
// VMO with fl_dma_import. Never retry a failed hardware request in RAM.
#define FL_DMA_HEAPS(X) \
    X("/dev/dma_heap/system_heap") X("/dev/system_heap2") \
    X("/dev/dma_heap/tiny_heap") X("/dev/dma_heap/snapshot_heap") \
    X("/dev/dma_heap/misc_heap") X("/dev/dma_heap/aod_heap") \
    X("/dev/dma_heap/npu_device_hugepage_heap")
struct fl_dma;
struct dma_buf;
struct fl_alloc;
int fl_board_heap_allocate(const char *, struct fl_dma *, struct dma_buf *,
                           const struct fl_alloc *) __attribute__((weak));
