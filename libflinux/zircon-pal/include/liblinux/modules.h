// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <zircon/types.h>
int fl_modules_stage(const void *, unsigned long);
int liblinux_pal_module_alloc_init(const void *, unsigned long);
int liblinux_pal_module_alloc_prepare(const void *, unsigned long);
int liblinux_pal_module_alloc_prepare_hkip(const void *, unsigned long);
int liblinux_pal_module_alloc_release(const void *, unsigned long *);
int liblinux_pal_set_pageattr(const void *, int, int, int);
int liblinux_pal_set_pageattr_ex(const void *, int, int, int);
int fl_ro_after_init_bind(const void *, unsigned long);
// Board provider grants an exclusive protected data VMO for this address.
// Ownership passes to the PAL on success. No executable grants here.
typedef int (*fl_module_provider)(uintptr_t, size_t, zx_handle_t *);
int fl_protected_modules_bind(fl_module_provider);
