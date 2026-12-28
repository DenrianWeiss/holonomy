// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <zircon/types.h>

// The board / LibLinux page provider must verify this page has a valid
// struct page for phys_to_page. An IOVA is not generally a CPU address.
// Called under the pin registry lock. Must not call the registry recursively.
typedef int (*fl_page_address)(zx_koid_t, size_t, zx_paddr_t, unsigned long long *);
int fl_xdp_bind(zx_handle_t bti, fl_page_address translate);
int fl_xdp_unbind(void);
int liblinux_pal_get_user_pages(unsigned long, size_t, unsigned long long *, size_t);
int liblinux_pal_put_user_pages(unsigned long, size_t, unsigned long long *, size_t);
int lnxbase_iofast_compact_pfn_v(unsigned, unsigned long long *, unsigned long, unsigned,
                                  unsigned *);
