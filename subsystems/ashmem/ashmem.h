// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <zircon/types.h>
struct ashmem {
    zx_handle_t vmo, control;
    struct ashmem_control *shared;
    unsigned prot;
    size_t size;
    char name[256];
};
void ashmem_open(struct ashmem *);
void ashmem_close(struct ashmem *);
int ashmem_ioctl(struct ashmem *, unsigned, uintptr_t);
int ashmem_view(struct ashmem *, unsigned, size_t, size_t, zx_handle_t *);
struct ashmem *ashmem_by_fd(long);

// Export returns owned duplicates in data, control order. Only the supervisor
// maps control. Import into an empty descriptor consumes both handles on success.
int ashmem_export(struct ashmem *, zx_handle_t pair[2]);
int ashmem_import(struct ashmem *, zx_handle_t data, zx_handle_t control);
