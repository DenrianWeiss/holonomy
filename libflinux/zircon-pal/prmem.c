// SPDX-License-Identifier: GPL-2.0-only
// Monotonic SELinux policy storage. Each pool has its own non-executable
// VMAR. Only a read-only VMO handle is retained after the initial mapping.
#include <liblinux/prmem.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <threads.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>

struct pool {
    size_t capacity, alignment, used;
    zx_handle_t region, readonly;
    uintptr_t base;
    int sealed;
};
static struct pool policy = {.capacity = 64u << 20, .alignment = 32};
static struct pool state = {.alignment = sizeof(void *)};
static mtx_t guard;
static once_flag once = ONCE_FLAG_INIT;
static void init_guard(void) {
    if (mtx_init(&guard, mtx_plain) != thrd_success)
        __builtin_trap();
    state.capacity = zx_system_get_page_size();
}

static void *init_pool(struct pool *p) {
    call_once(&once, init_guard);
    mtx_lock(&guard);
    if (!p->base && !p->sealed) {
        zx_handle_t region = 0, vmo = 0, ro = 0;
        uintptr_t addr = 0, base = 0;
        if (zx_vmo_create(p->capacity, 0, &vmo) ||
            zx_handle_duplicate(vmo, ZX_RIGHT_READ | ZX_RIGHT_MAP, &ro) ||
            zx_vmar_allocate(zx_vmar_root_self(), ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE |
                             ZX_VM_CAN_MAP_SPECIFIC, 0, p->capacity, &region, &base) ||
            zx_vmar_map(region, ZX_VM_SPECIFIC | ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                        0, vmo, 0, p->capacity, &addr) || addr != base) {
            if (region) {
                zx_vmar_destroy(region);
                zx_handle_close(region);
            }
            if (ro)
                zx_handle_close(ro);
        } else {
            p->region = region;
            p->readonly = ro;
            p->base = base;
        }
        if (vmo)
            zx_handle_close(vmo);
    }
    void *result = p->base ? p : NULL;
    mtx_unlock(&guard);
    return result;
}
void *liblinux_pal_sel_seharmony_pool_init(void) { return init_pool(&policy); }
void *liblinux_pal_sel_seharmony_prot_pool_init(void) { return init_pool(&state); }

static void *allocate(struct pool *p, size_t size, int flags, const char *src) {
    // Huawei PRMEM_NO_FLAGS and PRMEM_ZERO. Fresh VMO bytes are zeroed.
    if ((p != &policy && p != &state) || !size || (flags & ~3))
        return NULL;
    call_once(&once, init_guard);
    mtx_lock(&guard);
    size_t off = (p->used + p->alignment - 1) & ~(p->alignment - 1);
    void *result = NULL;
    if (!p->sealed && p->base && off <= p->capacity && size <= p->capacity - off) {
        result = (void *)(p->base + off);
        if (src)
            memcpy(result, src, size);
        p->used = off + size;
    } else {
        char line[128];
        int n = snprintf(line, sizeof line, "FL_PRMEM used=%zu capacity=%zu request=%zu sealed=%d\n",
                         p->used, p->capacity, size, p->sealed);
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, n);
    }
    mtx_unlock(&guard);
    return result;
}
void *liblinux_pal_prmem_malloc(void *p, size_t size, int flags) {
    return allocate(p, size, flags, NULL);
}
void *liblinux_pal_prmem_calloc(void *p, size_t n, size_t size, int flags) {
    return n && size <= SIZE_MAX / n ? allocate(p, n * size, flags, NULL) : NULL;
}
char *liblinux_pal_prmem_strdup(void *p, const char *s, int flags) {
    return s ? allocate(p, strlen(s) + 1, flags, s) : NULL;
}

static void seal(struct pool *p) {
    if (p->sealed)
        return;
    uintptr_t addr;
    // The PAL protection ABI returns void. Stop the core if the mapping
    // cannot be replaced with one whose maximum rights exclude writes.
    if (!p->base || zx_vmar_map(p->region, ZX_VM_SPECIFIC_OVERWRITE | ZX_VM_PERM_READ,
                                0, p->readonly, 0, p->capacity, &addr) || addr != p->base)
        __builtin_trap();
    zx_handle_close(p->readonly);
    zx_handle_close(p->region);
    p->sealed = 1;
}
void liblinux_pal_prmem_protect_pool(void *p) {
    if (p != &policy && p != &state)
        __builtin_trap();
    call_once(&once, init_guard);
    mtx_lock(&guard);
    seal(p);
    mtx_unlock(&guard);
}
void liblinux_pal_prmem_sec_region_protect(void) {
    call_once(&once, init_guard);
    mtx_lock(&guard);
    seal(&state);
    seal(&policy);
    mtx_unlock(&guard);
}
