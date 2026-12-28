// SPDX-License-Identifier: GPL-2.0-only
// Kernel-side virtual mappings for provider-supplied RAM and device VMOs.
// A guest physical address only selects an offset within an existing grant.
#include <liblinux/iomem.h>
#include <liblinux/remap.h>
#include <pthread.h>
#include <stdio.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

#define GRANTS 128
#define ARENAS 1024
#define PAGE ((size_t)zx_system_get_page_size())
struct grant {
    uint64_t first, end;
    zx_handle_t vmo;
    unsigned prot, cache;
    int reserved;
};
struct arena {
    uintptr_t base;
    size_t size;
    zx_handle_t region;
    unsigned prot, cache;
    uint64_t used[2];
    zx_handle_t allocation;
    int usermap;
};
static unsigned long vm_pages;
static struct grant grants[GRANTS];
static struct arena arenas[ARENAS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static unsigned cache_type(unsigned flags) {
    if (flags & ~31u)
        return 0;
    switch (flags & 7) {
    case 0: case 1: return 1;
    case 2: return 2;
    case 4: return 4;
    default: return 0;
    }
}

int fl_memory_register(uint64_t first, zx_handle_t vmo, unsigned prot, enum fl_memory_kind kind) {
    zx_info_vmo_t info;
    if ((prot != 1 && prot != 3) || (kind != FL_IO_MEMORY && kind != FL_RESERVED_RAM) ||
        zx_object_get_info(vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL) ||
        !info.size_bytes || info.size_bytes % PAGE ||
        first > (UINT64_MAX - info.size_bytes) / PAGE)
        return -22;
    unsigned cache;
    switch (info.cache_policy) {
    case ZX_CACHE_POLICY_CACHED: cache = 1; break;
    case ZX_CACHE_POLICY_WRITE_COMBINING: cache = 2; break;
    case ZX_CACHE_POLICY_UNCACHED_DEVICE: cache = 4; break;
    default: return -95;
    }
    if (kind == FL_RESERVED_RAM && cache != 1)
        return -22;
    uint64_t end = first + info.size_bytes / PAGE;
    pthread_mutex_lock(&lock);
    struct grant *slot = NULL;
    int rc = -28;
    for (unsigned i = 0; i < GRANTS; i++) {
        struct grant *g = grants + i;
        if (!g->vmo)
            slot = g;
        else if (first < g->end && g->first < end) {
            rc = -17;
            goto out;
        }
    }
    if (slot) {
        zx_handle_t h;
        zx_rights_t rights = ZX_RIGHT_MAP | ZX_RIGHT_READ | ((prot & 2) ? ZX_RIGHT_WRITE : 0);
        if (zx_handle_duplicate(vmo, rights, &h))
            rc = -13;
        else {
            *slot = (struct grant){first, end, h, prot, cache, kind == FL_RESERVED_RAM};
            rc = 0;
        }
    }
out:
    pthread_mutex_unlock(&lock);
    return rc;
}

int fl_memory_enable(uint64_t first, uint64_t end) {
    if (end <= first)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -2;
    // Match exactly. A node covering unrelated grants cannot widen access.
    for (unsigned i = 0; i < GRANTS; i++) {
        struct grant *g = grants + i;
        if (g->vmo && first == g->first && end == g->end) {
            rc = g->reserved ? 0 : -17;
            g->reserved = 0;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

void liblinux_pal_mem_enable_rsv_mem(unsigned long first, unsigned long end) {
    int rc = fl_memory_enable(first, end);
    if (rc && rc != -17) {
        static const char msg[] = "FL_RSV no matching platform RAM grant\n";
        zx_debug_write(msg, sizeof msg - 1);
    }
}

int fl_memory_unregister(uint64_t first) {
    pthread_mutex_lock(&lock);
    int rc = -2;
    for (unsigned i = 0; i < GRANTS; i++) {
        struct grant *g = grants + i;
        if (!g->vmo || g->first != first)
            continue;
        // Do not recycle a PFN range while old mappings can exist.
        for (unsigned j = 0; j < ARENAS; j++)
            if (arenas[j].used[i / 64] & (1ULL << (i % 64))) {
                rc = -16;
                goto out;
            }
        zx_handle_close(g->vmo);
        *g = (struct grant){0};
        rc = 0;
        break;
    }
out:
    pthread_mutex_unlock(&lock);
    return rc;
}

static struct arena *find_arena(uintptr_t addr) {
    for (unsigned i = 0; i < ARENAS; ++i)
        if (arenas[i].region && addr >= arenas[i].base && addr - arenas[i].base < arenas[i].size)
            return &arenas[i];
    return NULL;
}

void *liblinux_pal_vm_prepare(unsigned long addr, unsigned long size, unsigned long prot, unsigned flags) {
    if (!size || size % PAGE || addr % PAGE || addr > UINTPTR_MAX - size ||
        (prot && prot != 1 && prot != 3) || !cache_type(flags))
        return NULL;
    unsigned opts = ZX_VM_CAN_MAP_SPECIFIC | ZX_VM_CAN_MAP_READ;
    if (prot & 2)
        opts |= ZX_VM_CAN_MAP_WRITE;
    uintptr_t offset = 0;
    if (addr) {
        zx_info_vmar_t root;
        if (zx_object_get_info(zx_vmar_root_self(), ZX_INFO_VMAR, &root, sizeof root, NULL, NULL) ||
            addr < root.base || size > root.len || addr - root.base > root.len - size)
            return NULL;
        offset = addr - root.base;
        opts |= ZX_VM_SPECIFIC;
    }
    pthread_mutex_lock(&lock);
    void *result = NULL;
    for (unsigned i = 0; i < ARENAS; i++) {
        if (arenas[i].region)
            continue;
        zx_handle_t region;
        uintptr_t base;
        zx_status_t status = zx_vmar_allocate(zx_vmar_root_self(), opts, offset, size, &region, &base);
        if (!status) {
            arenas[i] = (struct arena){.base = base, .size = size, .region = region,
                                       .prot = prot, .cache = cache_type(flags)};
            result = (void *)base;
        } else if (addr) {
            char message[96];
            int n = snprintf(message, sizeof message,
                             "FL_VM_PREPARE fixed bytes=%lu status=%d\n", size, status);
            if (n > 0 && (size_t)n < sizeof message)
                zx_debug_write(message, n);
        }
        break;
    }
    pthread_mutex_unlock(&lock);
    return result;
}

static struct grant *find_grant(uint64_t first, uint64_t end) {
    for (unsigned i = 0; i < GRANTS; i++) {
        struct grant *g = grants + i;
        if (g->vmo && !g->reserved && first >= g->first && end <= g->end)
            return g;
    }
    return NULL;
}

int liblinux_pal_vm_mmap_batch(void *array, unsigned count, unsigned long addr,
                               unsigned long prot, unsigned flags) {
    if (!array || !count || count > 128 || addr % PAGE)
        return -22;
    const struct fl_pfn_range *ranges = array;
    pthread_mutex_lock(&lock);
    struct arena *a = find_arena(addr);
    int rc = -22;
    if (!a || a->allocation)
        goto out;
    if ((prot != 1 && prot != 3) || (prot & ~a->prot) || cache_type(flags) != a->cache) {
        rc = -13;
        goto out;
    }
    size_t offset = addr - a->base, done = 0;
    uint64_t used[2] = {0};
    rc = 0;
    for (unsigned i = 0; i < count; i++) {
        struct fl_pfn_range r = ranges[i];
        if (r.start >= r.end || r.end - r.start > (a->size - offset - done) / PAGE) {
            rc = -22;
            break;
        }
        struct grant *g = find_grant(r.start, r.end);
        if (!g || (prot & ~g->prot) || g->cache != a->cache) {
            rc = -13;
            break;
        }
        size_t size = (r.end - r.start) * PAGE;
        uintptr_t mapped;
        int status = zx_vmar_map(a->region, ZX_VM_SPECIFIC | (unsigned)prot, offset + done,
                                 g->vmo, (r.start - g->first) * PAGE, size, &mapped);
        if (status) {
            rc = status == ZX_ERR_ALREADY_EXISTS ? -17 : status == ZX_ERR_ACCESS_DENIED ? -13 : -12;
            break;
        }
        unsigned index = g - grants;
        used[index / 64] |= 1ULL << (index % 64);
        done += size;
    }
    if (rc && done && zx_vmar_unmap(a->region, addr, done))
        __builtin_trap();
    if (!rc) {
        a->used[0] |= used[0];
        a->used[1] |= used[1];
    }
out:
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_vm_mmap(unsigned long pa, unsigned long va, unsigned long size,
                         unsigned long prot, unsigned flags) {
    if (!size || pa % PAGE || size % PAGE || pa > UINTPTR_MAX - size)
        return -22;
    struct fl_pfn_range range = {pa / PAGE, (pa + size) / PAGE};
    return liblinux_pal_vm_mmap_batch(&range, 1, va, prot, flags);
}

int liblinux_pal_vm_unpopulate(void *ptr, unsigned long size) {
    uintptr_t addr = (uintptr_t)ptr;
    if (!size || addr % PAGE || size % PAGE)
        return -22;
    pthread_mutex_lock(&lock);
    struct arena *a = find_arena(addr);
    int rc = -22;
    if (a && !a->allocation && size <= a->size - (addr - a->base))
        rc = zx_vmar_unmap(a->region, addr, size) ? -5 : 0;
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_vm_zap(unsigned long addr, unsigned long size, unsigned flags) {
    return flags ? -95 : liblinux_pal_vm_unpopulate((void *)addr, size);
}

int liblinux_pal_vm_unmap(const void *ptr) {
    pthread_mutex_lock(&lock);
    struct arena *a = find_arena((uintptr_t)ptr);
    int rc = -22;
    if (a && a->base == (uintptr_t)ptr) {
        rc = zx_vmar_destroy(a->region) ? -5 : 0;
        if (!rc) {
            if (a->allocation) {
                vm_pages -= a->size / PAGE;
                zx_handle_close(a->allocation);
            }
            zx_handle_close(a->region);
            *a = (struct arena){0};
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

void *liblinux_pal_ioremap_ex(unsigned long pa, unsigned long size, unsigned long prot,
                              unsigned flags, const void *caller) {
    (void)caller;
    void *base = liblinux_pal_vm_prepare(0, size, prot, flags);
    if (base && liblinux_pal_vm_mmap(pa, (uintptr_t)base, size, prot, flags)) {
        liblinux_pal_vm_unmap(base);
        return NULL;
    }
    return base;
}
void *liblinux_pal_ioremap(unsigned long pa, unsigned long size, unsigned long prot, const void *caller) {
    return liblinux_pal_ioremap_ex(pa, size, prot, 4, caller);
}

// Generic Linux vmalloc allocations are private unless VM_USERMAP is set.
// Executable pages require a separate loader and are never granted here.
void *liblinux_pal_vmalloc_range_ex(unsigned long size, unsigned long align, unsigned long start,
                                    unsigned long end, unsigned long prot, unsigned long flags,
                                    const void *caller) {
    (void)caller;
    if (!size || (align & (align - 1)) || align > (1UL << 30) ||
        (prot != 1 && prot != 3) || (flags & ~0x810UL))
        return NULL;
    if (align < PAGE)
        align = PAGE;
    if (size > SIZE_MAX - (align - 1) || start >= end)
        return NULL;
    size = (size + align - 1) & ~(align - 1);
    if (size > end - start)
        return NULL;
    zx_handle_t vmo;
    if (zx_vmo_create(size, 0, &vmo))
        return NULL;
    if ((flags & 0x800) && zx_vmo_op_range(vmo, ZX_VMO_OP_COMMIT, 0, size, NULL, 0)) {
        zx_handle_close(vmo);
        return NULL;
    }
    pthread_mutex_lock(&lock);
    void *result = NULL;
    for (unsigned i = 0; i < ARENAS; ++i) {
        if (arenas[i].region)
            continue;
        zx_handle_t region;
        uintptr_t base, mapped;
        unsigned opts = ZX_VM_CAN_MAP_SPECIFIC | ZX_VM_CAN_MAP_READ |
                        ((unsigned)__builtin_ctzl(align) << ZX_VM_ALIGN_BASE);
        if (prot & 2)
            opts |= ZX_VM_CAN_MAP_WRITE;
        if (zx_vmar_allocate(zx_vmar_root_self(), opts, 0, size, &region, &base))
            break;
        if (base < start || base > end - size ||
            zx_vmar_map(region, ZX_VM_SPECIFIC | (unsigned)prot, 0, vmo, 0, size, &mapped)) {
            zx_vmar_destroy(region);
            zx_handle_close(region);
            break;
        }
        arenas[i] = (struct arena){.base = base, .size = size, .region = region, .prot = prot,
                                   .cache = 1, .allocation = vmo, .usermap = !!(flags & 16)};
        vm_pages += size / PAGE;
        result = (void *)mapped;
        break;
    }
    pthread_mutex_unlock(&lock);
    if (!result)
        zx_handle_close(vmo);
    return result;
}
void liblinux_pal_vfree(const void *addr) { (void)liblinux_pal_vm_unmap(addr); }
unsigned long liblinux_pal_vmalloc_nr_pages(void) {
    pthread_mutex_lock(&lock);
    unsigned long n = vm_pages;
    pthread_mutex_unlock(&lock);
    return n;
}
int liblinux_pal_get_vmalloc_info(unsigned long addr, unsigned long *base, unsigned long *bytes) {
    if (!base || !bytes)
        return -22;
    pthread_mutex_lock(&lock);
    struct arena *a = find_arena(addr);
    int rc = -2;
    if (a) {
        *base = a->base;
        *bytes = a->size;
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}
static struct arena *shareable(uintptr_t addr, size_t size) {
    struct arena *a = find_arena(addr);
    return a && a->allocation && a->usermap && size && size <= a->size - (addr - a->base) ? a : NULL;
}
int liblinux_pal_check_vmalloc_size(void *ptr, unsigned long end_index) {
    pthread_mutex_lock(&lock);
    int rc = shareable((uintptr_t)ptr, end_index) ? 0 : -14;
    pthread_mutex_unlock(&lock);
    return rc;
}
int liblinux_pal_remap_vmalloc_range(unsigned long long key, unsigned long user, unsigned long addr,
                                     unsigned long size, unsigned long prot, unsigned flags) {
    if (addr % PAGE || size % PAGE || cache_type(flags) != 1 || (prot != 1 && prot != 3))
        return -22;
    pthread_mutex_lock(&lock);
    struct arena *a = shareable(addr, size);
    int rc = -13;
    if (a && !(prot & ~a->prot))
        rc = fl_alias_user_vmo(key, user, a->allocation, addr - a->base, size, prot);
    pthread_mutex_unlock(&lock);
    return rc;
}
