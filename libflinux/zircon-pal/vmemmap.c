// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/vmemmap.h>
#include <pthread.h>
#include <stdlib.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

// One metadata space per liblinux core, for the lifetime of the process.
// Never apply these operations to mappings supplied by the commercial guest.
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    uintptr_t start, size, stride;
    unsigned slab_bit;
    zx_handle_t vmo;
    struct usage {
        unsigned refs, pool_refs;
        int bitmap;
    } *users;
    int permanent;
} pages;

int liblinux_pal_iofast_page_info_init(unsigned long start, unsigned long stride, unsigned bit) {
    size_t page = zx_system_get_page_size();
    if (!start || start % page || stride < sizeof(unsigned long) || page % stride || bit >= 64)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -16;
    if (!pages.start) {
        pages.start = start;
        pages.stride = stride;
        pages.slab_bit = bit;
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_vmemmap_init(struct liblinux_vmemmap_info *info) {
    size_t page = zx_system_get_page_size();
    if (!info || !info->vmemmap_size || info->vmemmap_size % page)
        return -22;
    // The generic ARM64 configuration has neither a highmem sentinel nor
    // the manufacturer's IOFAST backing store.
    if (info->page_addr || info->flags & ~1u)
        return -95;
    zx_info_vmar_t root;
    zx_handle_t space = zx_vmar_root_self();
    size_t size = info->vmemmap_size;
    uintptr_t start = info->vmemmap_start;
    if (zx_object_get_info(space, ZX_INFO_VMAR, &root, sizeof root, NULL, NULL) ||
        start < root.base || size > root.len || start - root.base > root.len - size)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -16;
    if (pages.vmo)
        goto out;
    rc = -22;
    if (!pages.start || pages.start != start || pages.stride != info->page_size)
        goto out;
    rc = -12;
    struct usage *users = calloc(size / page, sizeof *users);
    if (!users)
        goto out;
    zx_handle_t vmo = ZX_HANDLE_INVALID;
    uintptr_t mapped;
    if (zx_vmo_create(size, 0, &vmo) ||
        (info->flags && zx_vmo_op_range(vmo, ZX_VMO_OP_COMMIT, 0, size, NULL, 0)) ||
        zx_vmar_map(space, ZX_VM_SPECIFIC | ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    start - root.base, vmo, 0, size, &mapped)) {
        if (vmo)
            zx_handle_close(vmo);
        free(users);
        goto out;
    }
    pages.size = size;
    pages.vmo = vmo;
    pages.users = users;
    pages.permanent = info->flags;
    rc = 0;
out:
    pthread_mutex_unlock(&lock);
    return rc;
}

// Linux's bitmap already accounts for sharing between struct page entries.
// PAL pool users independently hold references to each intersecting page.
static int update(uintptr_t addr, size_t size, int bitmap, int acquire) {
    size_t page = zx_system_get_page_size();
    if (!size || (bitmap && (addr % page || size % page)))
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -22;
    if (!pages.vmo || addr < pages.start || size > pages.size ||
        addr - pages.start > pages.size - size)
        goto out;
    size_t first = (addr - pages.start) / page;
    size_t end = (addr - pages.start + size - 1) / page + 1;
    rc = 0;
    if (pages.permanent)
        goto out;
    if (acquire) {
        for (size_t i = first; !bitmap && i < end; ++i)
            if (pages.users[i].refs == UINT32_MAX) {
                rc = -75;
                goto out;
            }
        if (zx_vmo_op_range(pages.vmo, ZX_VMO_OP_COMMIT, first * page,
                            (end - first) * page, NULL, 0)) {
            rc = -12;
            goto out;
        }
    }
    for (size_t i = first; i < end; ++i) {
        struct usage next = pages.users[i];
        if (bitmap)
            next.bitmap = acquire;
        else if (acquire)
            ++next.refs;
        else if (next.refs)
            --next.refs;
        else
            continue;
        if (!next.bitmap && !next.refs && !next.pool_refs &&
            zx_vmo_op_range(pages.vmo, ZX_VMO_OP_DECOMMIT, i * page, page, NULL, 0)) {
            rc = -5;
            break;
        }
        pages.users[i] = next;
    }
out:
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_page_alloc_populate(const void *p, unsigned long n) {
    return update((uintptr_t)p, n, 0, 1);
}
int liblinux_pal_page_alloc_unpopulate(const void *p, unsigned long n) {
    return update((uintptr_t)p, n, 0, 0);
}
int liblinux_vmemmap_pg_populate(void *p, unsigned long n) {
    return update((uintptr_t)p, n, 1, 1);
}
int liblinux_vmemmap_pg_unpopulate(void *p, unsigned long n) {
    return update((uintptr_t)p, n, 1, 0);
}

// The Linux buddy can split a block before returning it. Account for each
// struct page rather than assuming that frees match the allocation order.
int fl_vmemmap_pool_range(unsigned long index, unsigned long count, int acquire) {
    size_t page = zx_system_get_page_size();
    pthread_mutex_lock(&lock);
    int rc = -22;
    if (!pages.vmo || !count || index >= pages.size / pages.stride ||
        count > pages.size / pages.stride - index)
        goto done;
    rc = 0;
    if (pages.permanent)
        goto done;
    size_t per = page / pages.stride;
    size_t first = index / per, last = (index + count - 1) / per;
    for (size_t i = first; i <= last; ++i) {
        size_t left = i == first ? index : i * per;
        size_t right = i == last ? index + count : (i + 1) * per;
        unsigned refs = pages.users[i].pool_refs;
        if (right - left > (acquire ? UINT32_MAX - refs : refs)) {
            rc = -34;
            goto done;
        }
    }
    if (acquire && zx_vmo_op_range(pages.vmo, ZX_VMO_OP_COMMIT, first * page,
                                   (last - first + 1) * page, NULL, 0)) {
        rc = -12;
        goto done;
    }
    for (size_t i = first; i <= last; ++i) {
        size_t left = i == first ? index : i * per;
        size_t right = i == last ? index + count : (i + 1) * per;
        struct usage *u = &pages.users[i];
        if (acquire)
            u->pool_refs += right - left;
        else {
            u->pool_refs -= right - left;
            if (!u->pool_refs && !u->refs && !u->bitmap)
                zx_vmo_op_range(pages.vmo, ZX_VMO_OP_DECOMMIT, i * page, page, NULL, 0);
        }
    }
done:
    pthread_mutex_unlock(&lock);
    return rc;
}
