// SPDX-License-Identifier: GPL-2.0-only
// Cache attributes only. This does not allocate secure memory, grant DMA
// access, or transfer ownership to a trusted execution environment.
#include <liblinux/linmap.h>
#include <pthread.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

typedef struct liblinux_change_secmem_linmap_attr_batch range;
enum { LIMIT = 256 };
struct window {
    range span;
    zx_handle_t region, vmo;
    uintptr_t base;
    int mapped;
};
static struct window windows[LIMIT];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static int map(struct window *w) {
    uintptr_t address;
    if (zx_vmar_map(w->region, ZX_VM_SPECIFIC | ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, w->vmo, 0, w->span.len, &address))
        return -12;
    w->mapped = 1;
    return 0;
}

int fl_linmap_open(unsigned long long pa, zx_handle_t vmo, uintptr_t *out) {
    zx_info_vmo_t info;
    zx_info_handle_count_t handles;
    size_t page = zx_system_get_page_size();
    if (!out || !pa || pa % page ||
        zx_object_get_info(vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL) ||
        zx_object_get_info(vmo, ZX_INFO_HANDLE_COUNT, &handles, sizeof handles, NULL, NULL) ||
        !info.size_bytes || info.size_bytes % page || info.size_bytes > UINT64_MAX - pa)
        return -22;
    if (info.parent_koid || info.num_children || info.num_mappings || handles.handle_count != 1 ||
        (info.flags & ZX_INFO_VMO_RESIZABLE))
        return -16;
    pthread_mutex_lock(&lock);
    int rc = -28;
    struct window *slot = NULL;
    for (unsigned i = 0; i < LIMIT; ++i) {
        struct window *w = windows + i;
        if (!w->region) {
            slot = w;
        } else if (pa < w->span.u.pa + w->span.len && w->span.u.pa < pa + info.size_bytes) {
            rc = -17;
            goto done;
        }
    }
    if (!slot)
        goto done;
    struct window tmp = {.span = {.u.pa = pa, .len = info.size_bytes}, .vmo = vmo};
    rc = -12;
    if (zx_vmar_allocate(zx_vmar_root_self(), ZX_VM_CAN_MAP_SPECIFIC | ZX_VM_CAN_MAP_READ |
                         ZX_VM_CAN_MAP_WRITE, 0, info.size_bytes, &tmp.region, &tmp.base))
        goto done;
    rc = map(&tmp);
    if (!rc && zx_handle_replace(vmo, ZX_RIGHT_SAME_RIGHTS, &tmp.vmo))
        __builtin_trap();
    if (rc) {
        zx_vmar_destroy(tmp.region);
        zx_handle_close(tmp.region);
    } else {
        *out = tmp.base;
        *slot = tmp;
    }
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

static struct window *find(uintptr_t base) {
    for (unsigned i = 0; i < LIMIT; ++i)
        if (base && windows[i].base == base)
            return windows + i;
    return NULL;
}
int fl_linmap_close(uintptr_t base) {
    pthread_mutex_lock(&lock);
    struct window *w = find(base);
    int rc = -2;
    if (w) {
        if (zx_vmar_destroy(w->region))
            __builtin_trap();
        zx_handle_close(w->region);
        zx_handle_close(w->vmo);
        *w = (struct window){0};
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int fl_linmap_policy(uintptr_t base, unsigned *out) {
    pthread_mutex_lock(&lock);
    struct window *w = find(base);
    zx_info_vmo_t info;
    int rc = -2;
    if (out && w && w->mapped &&
        !zx_object_get_info(w->vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL)) {
        *out = info.cache_policy;
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

static void unmap(struct window *w) {
    if (w->mapped && zx_vmar_unmap(w->region, w->base, w->span.len))
        __builtin_trap();
    w->mapped = 0;
}

int fl_linmap_change(const range *batch, unsigned long count, uintptr_t va, unsigned flags) {
    if (!batch || !count || count > LIMIT || (va && count != 1))
        return -22;
    unsigned policy;
    switch (flags) {
    case 1: policy = ZX_CACHE_POLICY_CACHED; break;
    case 2: policy = ZX_CACHE_POLICY_WRITE_COMBINING; break;
    case 4: policy = ZX_CACHE_POLICY_UNCACHED_DEVICE; break;
    default: return -22;
    }
    pthread_mutex_lock(&lock);
    unsigned char selected[LIMIT] = {0};
    int rc = -13;
    for (unsigned long j = 0; j < count; ++j) {
        unsigned i;
        for (i = 0; i < LIMIT; ++i) {
            const struct window *w = windows + i;
            if (w->mapped && w->span.u.pa == batch[j].u.pa && w->span.len == batch[j].len &&
                (!va || w->base == va))
                break;
        }
        if (i == LIMIT || selected[i])
            goto done;
        selected[i] = 1;
    }
    // Do not leave a partially converted batch accessible after a kernel error.
    for (unsigned i = 0; i < LIMIT; ++i)
        if (selected[i])
            unmap(windows + i);
    rc = -5;
    for (unsigned i = 0; i < LIMIT; ++i)
        if (selected[i] && zx_vmo_set_cache_policy(windows[i].vmo, policy))
            goto done;
    for (unsigned i = 0; i < LIMIT; ++i)
        if (selected[i] && map(windows + i)) {
            for (unsigned j = 0; j < i; ++j)
                if (selected[j])
                    unmap(windows + j);
            goto done;
        }
    rc = 0;
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

// The Huawei void ABI cannot report a failed transition to a heap driver.
void liblinux_pal_change_secpage_range(unsigned long long pa, unsigned long va,
                                      unsigned long size, unsigned flags) {
    range one = {.u.pa = pa, .len = size};
    if (!va || fl_linmap_change(&one, 1, va, flags))
        __builtin_trap();
}
void liblinux_pal_change_secpage_range_batch(const range *batch, unsigned long count, unsigned flags) {
    if (fl_linmap_change(batch, count, 0, flags))
        __builtin_trap();
}

int fl_cache_range(unsigned cmd, uintptr_t start, uintptr_t end) {
    unsigned flags;
    switch (cmd) {
    case 0: flags = ZX_CACHE_FLUSH_DATA | ZX_CACHE_FLUSH_INVALIDATE | ZX_CACHE_FLUSH_INSN; break;
    case 1:
    case 4: flags = ZX_CACHE_FLUSH_DATA | ZX_CACHE_FLUSH_INVALIDATE; break;
    case 2: flags = ZX_CACHE_FLUSH_INSN; break;
    case 3: flags = ZX_CACHE_FLUSH_DATA; break;
    default: return -95; // system-wide maintenance needs platform support
    }
    if (end < start || (!start && end))
        return -22;
    return start == end || !zx_cache_flush((const void *)start, end - start, flags) ? 0 : -5;
}
void liblinux_pal_flush_cache_range(unsigned cmd, unsigned long start, unsigned long end) {
    if (fl_cache_range(cmd, start, end))
        __builtin_trap();
}
