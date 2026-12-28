// SPDX-License-Identifier: GPL-2.0-only
// ARM64 UAPI from DevEco native/sysroot/usr/include/linux/ashmem.h.
#include "ashmem.h"
#include <liblinux/fl_port.h>
#include <string.h>
#include <stdatomic.h>
#include <zircon/process.h>
#include <zircon/syscalls/object.h>
#include <zircon/syscalls.h>
void ashmem_open(struct ashmem *a) { *a = (struct ashmem){.prot = 3, .name = "dev/ashmem"}; }
void ashmem_close(struct ashmem *a) {
    if (a->shared)
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)a->shared, 4096);
    if (a->control)
        zx_handle_close(a->control);
    if (a->vmo)
        zx_handle_close(a->vmo);
    *a = (struct ashmem){0};
}
// The first transfer freezes the data VMO and its identity. The only
// subsequent mutation is a monotonic restriction of permissions.
struct ashmem_control {
    zx_koid_t data_id;
    uint64_t size;
    char name[256];
    _Atomic unsigned prot;
};
_Static_assert(sizeof(struct ashmem_control) <= 4096, "ashmem control page");

static unsigned protection(struct ashmem *a) {
    return a->shared ? atomic_load(&a->shared->prot) : a->prot;
}

static int describe(zx_handle_t v, zx_info_handle_basic_t *info, uint64_t *bytes) {
    return zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, info, sizeof *info, NULL, NULL) ||
           info->type != ZX_OBJ_TYPE_VMO || zx_vmo_get_size(v, bytes);
}
static struct ashmem_control *map_control(zx_handle_t control) {
    uintptr_t addr;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, control, 0, 4096, &addr))
        return NULL;
    return (void *)addr;
}

static const zx_rights_t transit = ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE |
    ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_INSPECT | ZX_RIGHT_MAP;
static zx_rights_t data_rights(unsigned prot) {
    return transit | ((prot & 1) ? ZX_RIGHT_READ : 0) | ((prot & 2) ? ZX_RIGHT_WRITE : 0);
}

int ashmem_export(struct ashmem *a, zx_handle_t pair[2]) {
    if (!a || !pair || !a->size || a->size > 0x7ffff000UL)
        return -22;
    if (!a->shared) {
        zx_handle_t control, data = a->vmo;
        if (zx_vmo_create(4096, 0, &control))
            return -12;
        if (!data && zx_vmo_create(a->size, 0, &data)) {
            zx_handle_close(control);
            return -12;
        }
        zx_info_handle_basic_t info;
        uint64_t bytes;
        struct ashmem_control *c = NULL;
        if (!describe(data, &info, &bytes) && bytes == ((a->size + 4095) & ~4095UL))
            c = map_control(control);
        if (!c) {
            if (!a->vmo)
                zx_handle_close(data);
            zx_handle_close(control);
            return -12;
        }
        c->data_id = info.koid;
        c->size = a->size;
        memcpy(c->name, a->name, sizeof c->name);
        atomic_init(&c->prot, a->prot);
        a->control = control;
        a->shared = c;
        a->vmo = data;
    }
    zx_handle_t copy;
    if (zx_handle_duplicate(a->vmo, data_rights(protection(a)), &copy))
        return -13;
    if (zx_handle_duplicate(a->control, data_rights(3), &pair[1])) {
        zx_handle_close(copy);
        return -13;
    }
    pair[0] = copy;
    return 0;
}

int ashmem_import(struct ashmem *a, zx_handle_t data, zx_handle_t control) {
    zx_info_handle_basic_t di, ci;
    uint64_t bytes, meta_bytes;
    if (!a || a->vmo || a->control || a->shared || describe(data, &di, &bytes) ||
        describe(control, &ci, &meta_bytes) || di.koid == ci.koid || meta_bytes != 4096 ||
        ci.rights != data_rights(3) || (di.rights & ~data_rights(3)))
        return -22;
    struct ashmem_control *c = map_control(control);
    if (!c)
        return -12;
    unsigned prot = atomic_load(&c->prot);
    if (c->data_id != di.koid || !c->size || c->size > 0x7ffff000UL ||
        ((c->size + 4095) & ~4095UL) != bytes || !memchr(c->name, 0, sizeof c->name) ||
        (prot & ~3u) || (di.rights & data_rights(prot)) != data_rights(prot)) {
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)c, 4096);
        return -22;
    }
    *a = (struct ashmem){.vmo = data, .control = control, .shared = c,
                         .prot = prot, .size = c->size};
    memcpy(a->name, c->name, sizeof a->name);
    return 0;
}

int ashmem_ioctl(struct ashmem *a, unsigned cmd, uintptr_t arg) {
    switch (cmd) {
    case 0x41007701: {
        if (a->vmo)
            return -22;
        char name[256] = {0};
        long rc = strncpy_from_user_nofault(name, (const void *)arg, sizeof name);
        if (rc && rc != -36)
            return rc;
        name[255] = 0;
        memset(a->name, 0, sizeof a->name);
        memcpy(a->name, name, strlen(name));
        return 0;
    }
    case 0x81007702:
        return __arch_copy_to_user((void *)arg, a->name, strlen(a->name) + 1) ? -14 : 0;
    case 0x40087703:
        if (a->vmo)
            return -22;
        if (arg > 0x7ffff000UL)
            return -27;
        a->size = arg;
        return 0;
    case 0x7704:
        return a->size;
    case 0x40087705: {
        unsigned old = protection(a);
        do {
            if (arg & ~(uintptr_t)old)
                return -22;
        } while (a->shared && !atomic_compare_exchange_weak(&a->shared->prot, &old, (unsigned)arg));
        a->prot = arg;
        return 0;
    }
    case 0x7706:
        return protection(a);
    default:
        return -25;
    }
}
int ashmem_view(struct ashmem *a, unsigned prot, size_t off, size_t size, zx_handle_t *view) {
    size_t rounded = (a->size + 4095) & ~4095UL;
    if (!size || off > rounded || size > rounded - off || (off & 4095))
        return -22;
    unsigned allowed = protection(a);
    if (prot & ~allowed)
        return -13;
    if (!a->vmo && zx_vmo_create(rounded, 0, &a->vmo))
        return -12;
    // A MAP_SHARED view must outlive its fd and be transferable to the
    // futex broker. Keep the same read/write ceiling as the mapping.
    zx_rights_t rights = ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | ZX_RIGHT_MAP;
    if (allowed & 1)
        rights |= ZX_RIGHT_READ;
    if (allowed & 2)
        rights |= ZX_RIGHT_WRITE;
    return zx_handle_duplicate(a->vmo, rights, view) ? -12 : 0;
}
