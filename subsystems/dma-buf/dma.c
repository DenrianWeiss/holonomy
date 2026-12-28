// SPDX-License-Identifier: GPL-2.0-only
#include "dma.h"
#include <liblinux/fl_port.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

_Static_assert(sizeof(struct fl_alloc) == 24 && sizeof(struct fl_segment) == 24, "ARM64 UAPI");
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct fl_dma *head;

static struct fl_dma *find(struct dma_buf *key) {
    for (struct fl_dma *d = head; d; d = d->next)
        if (d->key == key)
            return d;
    return NULL;
}
bool fl_dma_registered(struct dma_buf *key) {
    pthread_mutex_lock(&lock);
    bool present = find(key) != NULL;
    pthread_mutex_unlock(&lock);
    return present;
}

static void alloc_fail_diag(uint64_t len, unsigned fd_flags, uint64_t heap_flags, int rc) {
    static _Atomic unsigned seen;
    unsigned n = atomic_fetch_add_explicit(&seen, 1, memory_order_relaxed);
    if (n >= 16 && (n & 63u) != 0)
        return;
    char buf[160];
    int out = snprintf(buf, sizeof buf, "FL_DMA_ALLOC_FAIL len=%llu fd_flags=0x%x flags=0x%llx rc=%d\n",
                       (unsigned long long)len, fd_flags, (unsigned long long)heap_flags, rc);
    if (out > 0)
        zx_debug_write(buf, (size_t)out < sizeof buf ? (size_t)out : sizeof buf - 1);
}

// The exporter owns stable storage until close. The opaque key is never dereferenced.
int fl_dma_create(struct fl_dma *d, struct dma_buf *key, const struct fl_alloc *a) {
    if (!key || a->fd || !a->len || a->len > SIZE_MAX - 4095 ||
        (a->fd_flags & ~0x80003u) || (a->fd_flags & 3) == 3)
        return -22;
    if ((a->heap_flags & ~FL_DMA_HEAP_VALID_FLAGS) ||
        ((a->heap_flags & FL_DMA_HEAP_FLAG_OWNER_MASK) >> FL_DMA_HEAP_FLAG_OWNER_SHIFT) >
            FL_DMA_HEAP_FLAG_OWNER_MAX) {
        alloc_fail_diag(a->len, a->fd_flags, a->heap_flags, -95);
        return -95;
    }
    size_t size = (a->len + 4095) & ~4095UL;
    zx_handle_t v;
    if (zx_vmo_create(size, 0, &v))
        return -12;
    uint32_t policy = (a->heap_flags & FL_DMA_HEAP_FLAG_CACHED) ?
        ZX_CACHE_POLICY_CACHED : ZX_CACHE_POLICY_UNCACHED;
    int rc = zx_vmo_set_cache_policy(v, policy) ? -95 : fl_dma_import(d, key, v, a->fd_flags);
    if (rc) {
        alloc_fail_diag(a->len, a->fd_flags, a->heap_flags, rc);
        zx_handle_close(v);
    }
    return rc;
}
int fl_dma_import(struct fl_dma *d, struct dma_buf *key, zx_handle_t v, unsigned flags) {
    zx_info_handle_basic_t info;
    uint64_t size;
    if (!key || (flags & ~0x80003u) || (flags & 3) == 3 ||
        zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO || zx_vmo_get_size(v, &size) || !size || (size & 4095))
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -16;
    if (!find(key) && !d->vmo) {
        *d = (struct fl_dma){v, size, flags, 0, info.koid, key, head};
        head = d;
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}
void fl_dma_close(struct fl_dma *d) {
    pthread_mutex_lock(&lock);
    for (struct fl_dma **p = &head; *p; p = &(*p)->next)
        if (*p == d) {
            *p = d->next;
            if (d->metadata)
                zx_handle_close(d->metadata);
            zx_handle_close(d->vmo);
            *d = (struct fl_dma){0};
            break;
        }
    pthread_mutex_unlock(&lock);
}
int fl_dma_view(struct fl_dma *d, unsigned prot, size_t off, size_t n, zx_handle_t *view) {
    if (!d->vmo || !n || (off & 4095) || n > d->size || off > d->size - n)
        return -22;
    if ((prot & ~3u) || (d->flags & 3) == 1 || ((prot & 2) && !(d->flags & 2)))
        return -13;
    // A MAP_SHARED view must outlive its fd and be transferable to the
    // futex broker. Keep the same read/write ceiling as the mapping.
    zx_rights_t rights = ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | ZX_RIGHT_MAP | ZX_RIGHT_READ;
    if (d->flags & 2)
        rights |= ZX_RIGHT_WRITE;
    return zx_handle_duplicate(d->vmo, rights, view) ? -13 : 0;
}

static int sync_vmo(struct fl_dma *d, size_t off, size_t n, unsigned op) {
    if (!n || n > d->size || off > d->size - n)
        return -22;
    zx_status_t rc = zx_vmo_op_range(d->vmo, op, off, n, NULL, 0);
    return rc == ZX_ERR_NOT_SUPPORTED ? -95 : rc ? -5 : 0;
}

// Query live maps under the guest syscall gate. No cached user address survives
// MAP_FIXED, unmap, or exec. Cache operations always target the owned VMO.
static int mapping(uintptr_t addr, size_t n, zx_info_maps_mapping_t *out, size_t *off) {
    size_t count, available;
    if (zx_object_get_info(zx_process_self(), ZX_INFO_PROCESS_MAPS, NULL, 0, NULL, &available))
        return -14;
    if (available > SIZE_MAX / sizeof(zx_info_maps_t) - 16)
        return -12;
    size_t bytes = (available + 16) * sizeof(zx_info_maps_t);
    zx_info_maps_t *maps = malloc(bytes);
    if (!maps)
        return -12;
    int rc = -14;
    if (!zx_object_get_info(zx_process_self(), ZX_INFO_PROCESS_MAPS, maps, bytes,
                            &count, &available)) {
        for (size_t i = 0; i < count; ++i) {
            zx_info_maps_t *m = maps + i;
            if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || addr < m->base ||
                n > m->size || addr - m->base > m->size - n)
                continue;
            *out = m->u.mapping;
            *off = out->vmo_offset + (addr - m->base);
            rc = 0;
            break;
        }
    }
    free(maps);
    return rc;
}

int fl_dma_cache_op(struct dma_buf *key, unsigned long addr, unsigned long n, unsigned cmd) {
    if (cmd > 1 || !n || addr > UINTPTR_MAX - n)
        return -22;
    pthread_mutex_lock(&lock);
    struct fl_dma *d = find(key);
    zx_info_maps_mapping_t m;
    size_t off;
    int rc = d ? mapping(addr, n, &m, &off) : -14;
    if (!rc)
        rc = m.vmo_koid != d->koid ? -14 :
             sync_vmo(d, off, n, cmd ? ZX_VMO_OP_CACHE_INVALIDATE : ZX_VMO_OP_CACHE_CLEAN);
    pthread_mutex_unlock(&lock);
    return rc;
}

// The caller serializes guest mappings. Duplicate the registered handle while
// holding the descriptor lock so a close cannot redirect the pin operation.
int fl_dma_mapped_rw(uintptr_t addr, size_t n, zx_handle_t *vmo, zx_koid_t *koid, size_t *off) {
    if (!addr || !n || addr > UINTPTR_MAX - n || !vmo || !koid || !off)
        return -22;
    zx_info_maps_mapping_t m;
    int rc = mapping(addr, n, &m, off);
    if (rc)
        return rc;
    unsigned rw = ZX_VM_PERM_READ | ZX_VM_PERM_WRITE;
    if ((m.mmu_flags & rw) != rw)
        return -13;
    pthread_mutex_lock(&lock);
    rc = -14;
    for (struct fl_dma *d = head; d; d = d->next) {
        if (m.vmo_koid != d->koid || n > d->size || *off > d->size - n)
            continue;
        rc = -13;
        if ((d->flags & 3) != 2)
            continue;
        if (!zx_handle_duplicate(d->vmo, ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP, vmo)) {
            *koid = d->koid;
            rc = 0;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

#include "metadata.inc"

int fl_dma_ioctl(struct fl_dma *d, unsigned req, uintptr_t arg) {
    return fl_dma_ioctl_uid(d, req, arg, ~0u);
}
int fl_dma_ioctl_uid(struct fl_dma *d, unsigned req, uintptr_t arg, unsigned uid) {
    if (!d->vmo)
        return -9;
    if (req == FL_DMA_SEGMENT) {
        struct fl_segment s;
        if (__arch_copy_from_user(&s, (void *)arg, sizeof s))
            return -14;
        if (s.flags > 3 || s.address > UINTPTR_MAX - s.offset)
            return -22;
        return fl_dma_cache_op(d->key, s.address + s.offset, s.size, s.flags == 1);
    }
    if (req != FL_DMA_SYNC)
        return dma_metadata_ioctl(d, req, arg, uid);
    uint64_t flags;
    if (__arch_copy_from_user(&flags, (void *)arg, sizeof flags))
        return -14;
    if (flags > 7 || !(flags & 3))
        return -22;
    // CPU reads on BEGIN and writes on END require maintenance.
    if (flags & 4)
        return flags & 2 ? sync_vmo(d, 0, d->size, ZX_VMO_OP_CACHE_CLEAN) : 0;
    return flags & 1 ? sync_vmo(d, 0, d->size, ZX_VMO_OP_CACHE_INVALIDATE) : 0;
}
