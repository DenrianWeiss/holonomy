// SPDX-License-Identifier: GPL-2.0-only
// PFNs refer only to registered frames inside a device provider's VMO.
// There is no conversion from a DMA address or guest value to a host PA.
#include <liblinux/remap.h>
#include <liblinux/thread.h>
#include "../devhost-api/include/devhost/memory.h"
#include "../devhost-api/include/devhost/backend.h"
#include <zircon/process.h>
#include <stdatomic.h>
#include <stdio.h>
#include <pthread.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

struct binding {
    struct fl_pfn_window window;
    zx_handle_t region, vmo;
    uintptr_t base;
    unsigned cache;
};
static struct binding windows[128];
static struct devhost_vma_info devices[128];
static bool committed[128];
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;

int fl_pfn_open(const struct fl_pfn_window *w, zx_handle_t parent, zx_handle_t vmo, uintptr_t *out) {
    size_t page = zx_system_get_page_size();
    if (!w || !out || w->pid <= 0 || !w->vs_key || !w->vr_key || !w->bytes || w->bytes % page ||
        (w->rights != 1 && w->rights != 3) || w->first > UINT64_MAX - w->bytes / page)
        return -22;
    zx_info_vmo_t info;
    if (zx_object_get_info(vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL) || info.size_bytes < w->bytes)
        return -22;
    unsigned cache;
    switch (info.cache_policy) {
    case ZX_CACHE_POLICY_CACHED: cache = 1; break;
    case ZX_CACHE_POLICY_WRITE_COMBINING: cache = 2; break;
    case ZX_CACHE_POLICY_UNCACHED_DEVICE: cache = 4; break;
    default: return -95;
    }
    pthread_mutex_lock(&guard);
    int rc = -28;
    for (unsigned i = 0; i < 128; i++) {
        struct binding *b = &windows[i];
        if (b->region)
            continue;
        zx_handle_t copy;
        int write = w->rights & 2;
        if (zx_handle_duplicate(vmo, ZX_RIGHT_MAP | ZX_RIGHT_READ | (write ? ZX_RIGHT_WRITE : 0),
                                &copy)) {
            rc = -13;
            break;
        }
        uintptr_t base;
        zx_handle_t region;
        if (zx_vmar_allocate(parent, ZX_VM_CAN_MAP_SPECIFIC | ZX_VM_CAN_MAP_READ |
                             (write ? ZX_VM_CAN_MAP_WRITE : 0), 0, w->bytes, &region, &base)) {
            zx_handle_close(copy);
            rc = -12;
            break;
        }
        *b = (struct binding){*w, region, copy, base, cache};
        *out = base;
        rc = 0;
        break;
    }
    pthread_mutex_unlock(&guard);
    return rc;
}

int fl_pfn_close(uintptr_t base) {
    int rc = -2;
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < 128; i++) {
        struct binding *b = &windows[i];
        if (!b->region || b->base != base)
            continue;
        if (devices[i].len) {
            rc = -16;
            break;
        }
        if (zx_vmar_destroy(b->region)) {
            rc = -5;
            break;
        }
        zx_handle_close(b->region);
        if (b->vmo)
            zx_handle_close(b->vmo);
        *b = (struct binding){0};
        rc = 0;
        break;
    }
    pthread_mutex_unlock(&guard);
    return rc;
}

static int map_locked(struct binding *b, uintptr_t addr, const struct fl_pfn_range *ranges,
                      unsigned n, unsigned long prot, unsigned flags) {
    const struct fl_pfn_window *w = &b->window;
    size_t page = zx_system_get_page_size();
    if (!ranges || !n || addr % page)
        return -22;
    if ((prot != 1 && prot != 3) || (prot & ~w->rights))
        return -13;
    // Only cache flags, DMA_BUF and VM_USERMAP are understood here.
    if ((flags & ~31u) || (flags & 7) != b->cache)
        return -95;
    size_t offset = addr - b->base, available = (w->bytes - offset) / page;
    if (n > available)
        return -22;
    size_t done = 0;
    int rc = 0;
    for (unsigned i = 0; i < n; i++) {
        struct fl_pfn_range r = ranges[i];
        if (r.start < w->first || r.end <= r.start || r.end - w->first > w->bytes / page ||
            r.end - r.start > available) {
            rc = -22;
            break;
        }
        size_t bytes = (r.end - r.start) * page;
        uintptr_t mapped;
        int status = zx_vmar_map(b->region, ZX_VM_SPECIFIC | (unsigned)prot, offset + done,
                                 b->vmo, (r.start - w->first) * page, bytes, &mapped);
        if (status) {
            rc = status == ZX_ERR_ALREADY_EXISTS ? -17 : status == ZX_ERR_ACCESS_DENIED ? -13 : -12;
            break;
        }
        done += bytes;
        available -= bytes / page;
    }
    if (rc && done && zx_vmar_unmap(b->region, offset + b->base, done))
        __builtin_trap();
    return rc;
}

static int map_frames(uintptr_t addr, const struct fl_pfn_range *ranges, unsigned n,
                      unsigned long prot, unsigned flags, int pid, uint64_t key, int *state) {
    int rc = -3;
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < 128; i++) {
        struct binding *b = &windows[i];
        if (!b->region)
            continue;
        if (!b->vmo)
            continue;
        if (pid ? b->window.pid != pid || (key && key != b->window.vr_key) : b->window.vs_key != key)
            continue;
        rc = -14;
        if (addr < b->base || addr - b->base >= b->window.bytes)
            continue;
        rc = map_locked(b, addr, ranges, n, prot, flags);
        break;
    }
    pthread_mutex_unlock(&guard);
    if (state && (rc == -3 || rc == -14))
        *state = rc == -3 ? 1 : 2;
    return rc;
}
int liblinux_pal_remap_pa_range_batch_mm(unsigned long a, const void *r, unsigned n,
                                         unsigned long p, unsigned f, unsigned long long key, int *s) {
    return key ? map_frames(a, r, n, p, f, 0, key, s) : -22;
}
int liblinux_pal_remap_pa_range_batch_sp(unsigned long a, const struct fl_pfn_range *r, unsigned n,
                                         unsigned long p, unsigned f, int pid, unsigned long long key) {
    return pid > 0 && key ? map_frames(a, r, n, p, f, pid, key, NULL) : -22;
}
int liblinux_pal_remap_pfn_range(unsigned long a, unsigned long pfn, unsigned long size,
                                unsigned long p, unsigned f) {
    size_t page = zx_system_get_page_size();
    if (!size || size % page || !liblinux_pal_thread_get_my_data())
        return -22;
    struct fl_pfn_range r = {pfn, pfn + size / page};
    return map_frames(a, &r, 1, p, f, zircon_linux_pid(), 0, NULL);
}

int fl_user_window_open(uint64_t key, zx_handle_t parent, size_t bytes, unsigned rights, uintptr_t *out) {
    if (!key || !out || !bytes || bytes % zx_system_get_page_size() || (rights != 1 && rights != 3))
        return -22;
    pthread_mutex_lock(&guard);
    int rc = -28;
    for (unsigned i = 0; i < 128; ++i) {
        struct binding *b = &windows[i];
        if (b->region)
            continue;
        zx_handle_t region;
        uintptr_t base;
        unsigned opts = ZX_VM_CAN_MAP_SPECIFIC | ZX_VM_CAN_MAP_READ;
        if (rights & 2)
            opts |= ZX_VM_CAN_MAP_WRITE;
        if (zx_vmar_allocate(parent, opts, 0, bytes, &region, &base)) {
            rc = -12;
            break;
        }
        *b = (struct binding){.region = region, .base = base,
            .window = {.vs_key = key, .bytes = bytes, .rights = rights}};
        *out = base;
        rc = 0;
        break;
    }
    pthread_mutex_unlock(&guard);
    return rc;
}

static struct binding *find_user(uint64_t key, uintptr_t addr, size_t size) {
    if (!key || !size || (addr | size) % zx_system_get_page_size())
        return NULL;
    for (unsigned i = 0; i < 128; ++i) {
        struct binding *b = &windows[i];
        if (b->region && b->window.vs_key == key && b->window.bytes >= size &&
            addr >= b->base && addr - b->base <= b->window.bytes - size)
            return b;
    }
    return NULL;
}

int fl_alias_user_vmo(uint64_t key, uintptr_t addr, zx_handle_t vmo, size_t offset,
                      size_t size, unsigned prot) {
    pthread_mutex_lock(&guard);
    struct binding *b = find_user(key, addr, size);
    int rc = -14;
    if (b && !b->vmo) {
        rc = -13;
        if ((prot == 1 || prot == 3) && !(prot & ~b->window.rights)) {
            uintptr_t mapped;
            int status = zx_vmar_map(b->region, ZX_VM_SPECIFIC | prot, addr - b->base,
                                     vmo, offset, size, &mapped);
            rc = status == ZX_ERR_ALREADY_EXISTS ? -17 : status ? -14 : 0;
        }
    }
    pthread_mutex_unlock(&guard);
    return rc;
}

int liblinux_pal_vm_zap_ptes(unsigned long addr, unsigned long len, unsigned long long key) {
    pthread_mutex_lock(&guard);
    struct binding *b = find_user(key, addr, len);
    int rc = b && !zx_vmar_unmap(b->region, addr, len) ? 0 : -14;
    pthread_mutex_unlock(&guard);
    return rc;
}

// Linux owns its vm_area_struct. DevHost closes that object only after
// the whole Zircon mapping has been removed. The mmap lock held by the
// Linux caller protects the returned VMA beyond the registry lookup.
static struct {
    uintptr_t base, end;
    uint64_t key;
    zx_handle_t parent;
    fl_vma_close_fn release;
    unsigned seq;
} user;

int fl_usermap_open(zx_handle_t parent, size_t size, fl_vma_close_fn release, uintptr_t *base) {
    uint64_t key = liblinux_pal_current_mm();
    if (parent != zx_vmar_root_self() || !key || !release || !base || !size || size % zx_system_get_page_size())
        return -22;
    pthread_mutex_lock(&guard);
    int rc = -16;
    if (!user.parent) {
        uintptr_t addr;
        zx_handle_t region;
        unsigned opts = ZX_VM_CAN_MAP_SPECIFIC | ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE;
        rc = -12;
        if (!zx_vmar_allocate(parent, opts, 0, size, &region, &addr)) {
            user.parent = region;
            user.base = *base = addr;
            user.end = addr + size;
            user.key = key;
            user.release = release;
            rc = 0;
        }
    }
    pthread_mutex_unlock(&guard);
    return rc;
}

// modules/devhost/core.c registers the Linux munmap operation once.
// Reserve address space only. Physical storage comes from the mapping
// provider and must still pass its VMO rights and range checks.
int devhost_backend_register_umap_ops(struct devhost_umap_ops *ops) {
    if (!ops || !ops->munmap)
        return -22;
    uintptr_t base;
    int rc = fl_usermap_open(zx_vmar_root_self(), 256UL << 20, ops->munmap, &base);
    return rc == -16 ? -17 : rc;
}

int fl_usermap_close(void) {
    pthread_mutex_lock(&guard);
    int rc = -16;
    for (unsigned i = 0; i < 128; i++)
        if (devices[i].len)
            goto done;
    rc = -19;
    if (user.parent) {
        rc = -5;
        if (!zx_vmar_destroy(user.parent)) {
            zx_handle_close(user.parent);
            user.parent = ZX_HANDLE_INVALID;
            user.key = 0;
            user.release = NULL;
            rc = 0;
        }
    }
done:
    pthread_mutex_unlock(&guard);
    return rc;
}

// Hold guard while searching and reserving. high_limit is exclusive.
// Each collision skips the entire conflicting interval.
static unsigned long gap(const struct pal_vm_info *v) {
    if (!user.parent)
        return -19UL;
    unsigned long page = zx_system_get_page_size();
    if (!v || !v->length || v->length % page || (v->flags & ~1UL))
        return -22UL;
    unsigned long mask = v->align_mask | (page - 1);
    unsigned long offset = v->align_offset & v->align_mask;
    if (mask == ~0UL || (mask & (mask + 1)) || offset % page)
        return -22UL;
    uintptr_t lo = v->low_limit > user.base ? v->low_limit : user.base;
    uintptr_t hi = v->high_limit < user.end ? v->high_limit : user.end;
    while (hi > lo && hi - lo >= v->length) {
        uintptr_t last = hi - v->length;
        uintptr_t pad = v->flags ? (last - offset) & mask : (offset - lo) & mask;
        if (pad > last - lo)
            break;
        uintptr_t addr = v->flags ? last - pad : lo + pad;
        unsigned i;
        for (i = 0; i < 128; i++) {
            struct devhost_vma_info *m = &devices[i];
            if (!m->len || m->start >= addr + v->length || addr >= m->start + m->len)
                continue;
            if (v->flags)
                hi = m->start;
            else
                lo = m->start + m->len;
            break;
        }
        if (i == 128)
            return addr;
    }
    return -12UL;
}

unsigned long liblinux_pal_usermap_alloc_va(const struct pal_vm_info *v) {
    pthread_mutex_lock(&guard);
    unsigned long addr = gap(v);
    pthread_mutex_unlock(&guard);
    return addr;
}

unsigned long liblinux_pal_usermap_prepare(unsigned long hint, unsigned long len,
                                          unsigned long prot, unsigned long flags, void **priv) {
    unsigned long page = zx_system_get_page_size();
    if (!priv || !len || len % page || hint > UINTPTR_MAX - len)
        return -22UL;
    *priv = NULL;
    if (prot != 1 && prot != 3)
        return -13UL;
    // Device mappings only. No executable, protected, growable or XPM VMAs.
    if ((flags & ~0x10e013UL) || ((flags & 3) != 1 && (flags & 3) != 2) ||
        ((flags & 2) && (prot & 2)))
        return -95UL;
    bool fixed = flags & (0x10UL | 0x100000UL);
    if (fixed && (!hint || hint % page))
        return -22UL;
    pthread_mutex_lock(&guard);
    unsigned long result = -19UL;
    if (!user.parent)
        goto done;
    struct pal_vm_info v = {.length = len, .low_limit = hint, .high_limit = hint + len};
    unsigned long addr = gap(&v);
    if (addr != hint) {
        if (fixed) {
            result = hint < user.base || hint + len > user.end ? -14UL : -17UL;
            goto done;
        }
        v.low_limit = user.base;
        v.high_limit = user.end;
        addr = gap(&v);
    }
    result = addr;
    if (addr >= user.end)
        goto done;
    result = -28UL;
    for (unsigned i = 0; i < 128; i++) {
        if (windows[i].region)
            continue;
        unsigned opts = ZX_VM_SPECIFIC | ZX_VM_CAN_MAP_SPECIFIC | ZX_VM_CAN_MAP_READ;
        if (prot & 2)
            opts |= ZX_VM_CAN_MAP_WRITE;
        zx_handle_t region;
        uintptr_t start;
        if (zx_vmar_allocate(user.parent, opts, addr - user.base, len, &region, &start)) {
            result = -12UL;
            break;
        }
        windows[i] = (struct binding){.region = region, .base = start,
            .window = {.vs_key = user.key, .bytes = len, .rights = prot}};
        devices[i] = (struct devhost_vma_info){.start = start, .len = len, .prot = prot,
            .flags = flags, .vma_id = i + 1, .seq = ++user.seq};
        *priv = &devices[i];
        result = start;
        break;
    }
done:
    pthread_mutex_unlock(&guard);
    return result;
}

void __liblinux_assign_vma_info(void *dh, void *ldk) {
    if (dh)
        ((struct devhost_vma_info *)dh)->priv = ldk;
}

static void discard(unsigned i) {
    if (zx_vmar_destroy(windows[i].region))
        __builtin_trap();
    zx_handle_close(windows[i].region);
    windows[i] = (struct binding){0};
    devices[i] = (struct devhost_vma_info){0};
    committed[i] = false;
}

void liblinux_pal_usermap_finish(const void *priv, int success) {
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < 128; i++) {
        if (priv != &devices[i] || !devices[i].len || committed[i])
            continue;
        if (success && devices[i].priv)
            committed[i] = true;
        else
            discard(i);
        break;
    }
    pthread_mutex_unlock(&guard);
}

void *liblinux_pal_find_vma_by_mm(unsigned long addr, unsigned long long key) {
    pthread_mutex_lock(&guard);
    void *result = NULL;
    if (key && key == user.key)
        for (unsigned i = 0; i < 128; i++)
            if (committed[i] && addr - devices[i].start < devices[i].len) {
                result = devices[i].priv;
                break;
            }
    pthread_mutex_unlock(&guard);
    return result;
}

int liblinux_pal_usermap_munmap(unsigned long addr, unsigned long len) {
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < 128; i++) {
        if (committed[i] && addr == devices[i].start && len == devices[i].len) {
            void *vma = devices[i].priv;
            fl_vma_close_fn release = user.release;
            discard(i);
            pthread_mutex_unlock(&guard);
            return release(vma, 0);
        }
    }
    pthread_mutex_unlock(&guard);
    return -22;
}

static atomic_bool revoked;
int fl_snapshot_revoked(void) { return atomic_load(&revoked); }
void liblinux_pal_snapshot_revoked(char *name, char *detail) {
    atomic_store(&revoked, true);
    char msg[190];
    int n = snprintf(msg, sizeof msg, "FL_CHECKPOINT revoked device=%.48s reason=%.96s\n",
                     name ? name : "?", detail ? detail : "?");
    if (n > 0 && n < (int)sizeof msg)
        zx_debug_write(msg, n);
}
