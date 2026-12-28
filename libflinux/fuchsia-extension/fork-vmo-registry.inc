// SPDX-License-Identifier: GPL-2.0-only
// Bounded cache of guest-mapped VMO handles keyed by immutable Zircon koid.
// Guest VMAs whose backing VMO is known can fork as shared mappings or direct
// COW children instead of serializing guest bytes into the snapshot VMO.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zircon/types.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

#ifndef FORK_VMO_CACHE_SLOTS
#define FORK_VMO_CACHE_SLOTS 8192u
#endif

struct fork_vmo_entry {
    uint64_t koid;
    zx_handle_t vmo;
};

static struct fork_vmo_entry fork_vmo_cache[FORK_VMO_CACHE_SLOTS];
#if FORK_VMO_CACHE_SLOTS & (FORK_VMO_CACHE_SLOTS - 1)
#error FORK_VMO_CACHE_SLOTS must be a power of two
#endif

static unsigned fork_vmo_slot(uint64_t koid) {
    return (unsigned)((koid * UINT64_C(0x9e3779b97f4a7c15)) >>
                      (64 - __builtin_ctz(FORK_VMO_CACHE_SLOTS))) &
           (FORK_VMO_CACHE_SLOTS - 1);
}

static void fork_vmo_remember(zx_handle_t v) {
    if (!v)
        return;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        !info.koid || !(info.rights & ZX_RIGHT_DUPLICATE))
        return;
    unsigned slot = fork_vmo_slot(info.koid);
    for (unsigned n = 0; n < 64; ++n, slot = (slot + 1) & (FORK_VMO_CACHE_SLOTS - 1)) {
        if (fork_vmo_cache[slot].koid == info.koid)
            return;
        if (!fork_vmo_cache[slot].koid) {
            zx_handle_t copy;
            if (!zx_handle_duplicate(v, ZX_RIGHT_SAME_RIGHTS, &copy)) {
                fork_vmo_cache[slot].vmo = copy;
                __atomic_store_n(&fork_vmo_cache[slot].koid, info.koid, __ATOMIC_RELEASE);
            }
            return;
        }
    }
}

static int map_guest_vmar_map(zx_handle_t region, unsigned flags, size_t off,
                              zx_handle_t v, size_t voff, size_t size, uintptr_t *addr) {
    int rc = zx_vmar_map(region, flags, off, v, voff, size, addr);
    if (!rc)
        fork_vmo_remember(v);
    return rc;
}

// Return 1 for a directly shared VMO handle or 2 for a new COW child handle in
// *out; return 0 when the caller must use its ordinary snapshot fallback.
// The caller owns *out on return 1 or 2.
int fork_vmo_acquire(uint64_t koid, unsigned perms, int shared, size_t voff,
                     size_t size, uint32_t *out) {
    if (!koid || !size || !out)
        return 0;
    *out = 0;
    unsigned slot = fork_vmo_slot(koid);
    zx_handle_t cached = 0;
    for (unsigned n = 0; n < 64; ++n, slot = (slot + 1) & (FORK_VMO_CACHE_SLOTS - 1)) {
        uint64_t have = __atomic_load_n(&fork_vmo_cache[slot].koid, __ATOMIC_ACQUIRE);
        if (!have)
            return 0;
        if (have == koid) {
            cached = fork_vmo_cache[slot].vmo;
            break;
        }
    }
    if (!cached)
        return 0;
    uint64_t vsz = 0;
    if (zx_vmo_get_size(cached, &vsz) || voff > vsz || size > vsz - voff)
        return 0;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(cached, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return 0;
    zx_rights_t need = ZX_RIGHT_MAP | ZX_RIGHT_DUPLICATE;
    if (perms & ZX_VM_PERM_READ)
        need |= ZX_RIGHT_READ;
    if (perms & ZX_VM_PERM_WRITE)
        need |= ZX_RIGHT_WRITE;
    if (perms & ZX_VM_PERM_EXECUTE)
        need |= ZX_RIGHT_EXECUTE;
    if (shared) {
        if ((info.rights & (need | ZX_RIGHT_TRANSFER)) != (need | ZX_RIGHT_TRANSFER))
            return 0;
        zx_handle_t copy;
        if (zx_handle_duplicate(cached, ZX_RIGHT_SAME_RIGHTS, &copy))
            return 0;
        *out = copy;
        return 1;
    }
    if (!(info.rights & ZX_RIGHT_READ))
        return 0;
    zx_handle_t child;
    if (zx_vmo_create_child(cached, ZX_VMO_CHILD_SNAPSHOT, voff, size, &child))
        return 0;
    *out = child;
    return 2;
}
