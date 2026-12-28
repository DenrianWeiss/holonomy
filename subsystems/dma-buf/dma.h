// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdbool.h>
#include <zircon/types.h>

struct dma_buf;
struct fl_dma {
    zx_handle_t vmo;
    size_t size;
    unsigned flags;
    zx_handle_t metadata;
    zx_koid_t koid;
    struct dma_buf *key;
    struct fl_dma *next;
};
struct fl_alloc {
    uint64_t len;
    uint32_t fd, fd_flags;
    uint64_t heap_flags;
};
struct fl_segment {
    uint64_t flags, address;
    uint32_t offset, size;
};
#define FL_HEAP_ALLOC 0xc0184800u
/* OpenHarmony vendor dma-heap flags. Bit 0 requests a cacheable buffer;
 * bit 6 is the system heap attribute passed by gralloc; bits 27..30 carry
 * OWNER_* (0 default, 1 GPU, 2 media codec; 3 is COUNT and invalid). */
#define FL_DMA_HEAP_FLAG_CACHED (1ULL << 0)
#define FL_DMA_HEAP_FLAG_SYSTEM_ATTR (1ULL << 6)
#define FL_DMA_HEAP_FLAG_OWNER_SHIFT 27
#define FL_DMA_HEAP_FLAG_OWNER_MASK (15ULL << 27)
#define FL_DMA_HEAP_FLAG_OWNER_MAX 2ULL
#define FL_DMA_HEAP_VALID_FLAGS \
    (FL_DMA_HEAP_FLAG_CACHED | FL_DMA_HEAP_FLAG_SYSTEM_ATTR | FL_DMA_HEAP_FLAG_OWNER_MASK)
#define FL_DMA_SYNC 0x40086200u
#define FL_DMA_SET_NAME_A 0x40046201u
#define FL_DMA_SET_NAME_B 0x40086201u
#define FL_DMA_SET_TYPE 0x40086202u
#define FL_DMA_SET_PROT 0x40046204u
#define FL_DMA_SET_INFO 0x40086204u
#define FL_DMA_SET_LEAK_TYPE 0x40086205u
#define FL_DMA_SET_AHOST 0xc0106206u
struct fl_dma_ahost { uint32_t info, reserved; uint64_t magic; };
struct fl_dma_tags {
    uint64_t koid;
    uint32_t ahost, type;
    char name[256], reclaim[8], leak[128], exporter[32];
};
enum { FL_DMA_UNTYPED, FL_DMA_PIXELMAP, FL_DMA_XCOMPONENT, FL_DMA_WEB, FL_DMA_LAST_BUFFER };
int fl_dma_set_exporter(struct fl_dma *, const char *);
int fl_dma_snapshot(struct fl_dma *, struct fl_dma_tags *);
int fl_dma_ioctl_uid(struct fl_dma *, unsigned, uintptr_t, unsigned);
int fl_dma_export_pair(struct fl_dma *, zx_handle_t [2]);
int fl_dma_import_pair(struct fl_dma *, struct dma_buf *, const zx_handle_t [2], unsigned);
#define FL_DMA_SEGMENT 0x40186203u

int fl_dma_create(struct fl_dma *, struct dma_buf *, const struct fl_alloc *);
// The RAM exporter is shared by CPU agents in the VM. Normal cached
// memory preserves arm64 DC ZVA semantics even for uncached heap clients.
// Board exporters select their own cache policy before fl_dma_import.
static inline int fl_dma_create_coherent(struct fl_dma *d, struct dma_buf *key,
                                         const struct fl_alloc *request) {
    struct fl_alloc a = *request;
    a.heap_flags |= FL_DMA_HEAP_FLAG_CACHED;
    return fl_dma_create(d, key, &a);
}
void fl_dma_close(struct fl_dma *);
int fl_dma_view(struct fl_dma *, unsigned, size_t, size_t, zx_handle_t *);
int fl_dma_ioctl(struct fl_dma *, unsigned, uintptr_t);
bool fl_dma_registered(struct dma_buf *);
int fl_dma_cache_op(struct dma_buf *, unsigned long, unsigned long, unsigned);
// On success the receiver takes ownership of the VMO.
int fl_dma_import(struct fl_dma *, struct dma_buf *, zx_handle_t, unsigned);
// Return an owned handle for the exact live read/write DMA-BUF mapping.
int fl_dma_mapped_rw(uintptr_t, size_t, zx_handle_t *, zx_koid_t *, size_t *);
