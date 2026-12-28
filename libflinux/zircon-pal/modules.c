// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/modules.h>
#include <pthread.h>
#include <stdlib.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

// gen_pool owns the address selection. Track exact allocation sizes, including
// the partially used last page, for gen_pool_free in the original module.c.
static struct allocation {
    uintptr_t start;
    size_t bytes, span;
    unsigned prot;
    struct allocation *next;
} *allocations;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static zx_handle_t region;
static int staged;
static uintptr_t pool, ro;
static size_t capacity, ro_size;
static fl_module_provider protected_vmo;

static int valid(uintptr_t base, size_t size) {
    size_t page = zx_system_get_page_size();
    return base && size && !(base % page) && !(size % page) && size <= UINTPTR_MAX - base;
}

int fl_protected_modules_bind(fl_module_provider fn) {
    if (!fn)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = protected_vmo || region ? -16 : 0;
    if (!rc)
        protected_vmo = fn;
    pthread_mutex_unlock(&lock);
    return rc;
}

static int reserve(const void *base, unsigned long size, int stage) {
    uintptr_t start = (uintptr_t)base;
    zx_handle_t root = zx_vmar_root_self();
    zx_info_vmar_t info;
    if (!valid(start, size) ||
        zx_object_get_info(root, ZX_INFO_VMAR, &info, sizeof info, NULL, NULL) ||
        start < info.base || size > info.len || start - info.base > info.len - size)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -16;
    if (staged && !stage && start == pool && size == capacity) {
        staged = 0;
        rc = 0;
    } else if (!region) {
        zx_handle_t child;
        uintptr_t address;
        if (!zx_vmar_allocate(root, ZX_VM_SPECIFIC | ZX_VM_CAN_MAP_SPECIFIC |
                              ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE,
                              start - info.base, size, &child, &address)) {
            region = child;
            staged = stage;
            pool = address;
            capacity = size;
            rc = 0;
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int fl_modules_stage(const void *base, unsigned long size) {
    return reserve(base, size, 1);
}
int liblinux_pal_module_alloc_init(const void *base, unsigned long size) {
    return reserve(base, size, 0);
}

static int prepare(const void *ptr, size_t size, int protected) {
    size_t page = zx_system_get_page_size();
    uintptr_t start = (uintptr_t)ptr;
    size_t span = (size + page - 1) & ~(page - 1);
    if (!valid(start, span))
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -22;
    if (!region || staged || start < pool || span > capacity || start - pool > capacity - span)
        goto done;
    rc = -17;
    for (struct allocation *a = allocations; a; a = a->next)
        if (start < a->start + a->span && a->start < start + span)
            goto done;
    rc = -95;
    if (protected && !protected_vmo)
        goto done;
    struct allocation *a = malloc(sizeof *a);
    rc = -12;
    if (!a)
        goto done;
    zx_handle_t vmo = ZX_HANDLE_INVALID;
    if (protected) {
        rc = protected_vmo(start, span, &vmo);
        if (rc || vmo == ZX_HANDLE_INVALID) {
            if (rc >= 0)
                rc = -5;
            goto fail;
        }
        zx_info_vmo_t info;
        zx_info_handle_count_t handles;
        rc = -13;
        if (zx_object_get_info(vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL) ||
            zx_object_get_info(vmo, ZX_INFO_HANDLE_COUNT, &handles, sizeof handles, NULL, NULL) ||
            handles.handle_count != 1 || info.num_mappings || info.parent_koid ||
            info.num_children || info.size_bytes != span || (info.flags & ZX_INFO_VMO_RESIZABLE))
            goto close;
    } else if (zx_vmo_create(span, 0, &vmo)) {
        goto fail;
    }
    uintptr_t mapped;
    rc = -12;
    if (!zx_vmar_map(region, ZX_VM_SPECIFIC | ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                     start - pool, vmo, 0, span, &mapped)) {
        *a = (struct allocation){mapped, size, span, 3, allocations};
        allocations = a;
        rc = 0;
    }
close:
    zx_handle_close(vmo);
fail:
    if (rc)
        free(a);
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_module_alloc_prepare(const void *addr, unsigned long size) {
    return prepare(addr, size, 0);
}
int liblinux_pal_module_alloc_prepare_hkip(const void *addr, unsigned long size) {
    return prepare(addr, size, 1);
}
int liblinux_pal_module_alloc_release(const void *addr, unsigned long *out) {
    pthread_mutex_lock(&lock);
    int rc = -22;
    for (struct allocation **p = &allocations; *p; p = &(*p)->next) {
        struct allocation *a = *p;
        if (a->start != (uintptr_t)addr)
            continue;
        rc = -5;
        if (!zx_vmar_unmap(region, a->start, a->span)) {
            if (out)
                *out = a->bytes;
            *p = a->next;
            free(a);
            rc = 0;
        }
        break;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_set_pageattr_ex(const void *addr, int pages, int set, int clear) {
    if (pages <= 0 || ((set | clear) & ~7) || (set & clear))
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -22;
    for (struct allocation *a = allocations; a; a = a->next) {
        if (a->start != (uintptr_t)addr || a->span != pages * (size_t)zx_system_get_page_size())
            continue;
        unsigned flags = (a->prot | set) & ~clear;
        rc = -13;
        // Only tighten permissions. Code needs an independently authorized
        // executable image and cannot be made executable from this data VMAR.
        if ((flags & ~a->prot) || !(flags & 1))
            break;
        if (!zx_vmar_protect(region, flags, a->start, a->span)) {
            a->prot = flags;
            rc = 0;
        }
        break;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int fl_ro_after_init_bind(const void *ptr, unsigned long size) {
    if (!valid((uintptr_t)ptr, size))
        return -22;
    pthread_mutex_lock(&lock);
    int rc = ro ? -16 : 0;
    if (!rc) {
        ro = (uintptr_t)ptr;
        ro_size = size;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_set_pageattr(const void *ptr, int pages, int set, int clear) {
    // setup.c mark_rodata_ro ignores errno. Do not continue on a failed seal.
    if (set != 1 || clear != 6 || pages <= 0)
        return -22;
    pthread_mutex_lock(&lock);
    if (!ro || (uintptr_t)ptr != ro || pages * (size_t)zx_system_get_page_size() != ro_size ||
        zx_vmar_protect(zx_vmar_root_self(), ZX_VM_PERM_READ, ro, ro_size))
        __builtin_trap();
    pthread_mutex_unlock(&lock);
    return 0;
}
