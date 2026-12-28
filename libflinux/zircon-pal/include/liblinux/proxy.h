// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
// Internal, synchronous calls only. The Huawei DMA-BUF extension exchanges
// kernel object pointers. Never forward guest buffers, commands or handles.
typedef int (*fl_proxy_fn)(unsigned, void *, size_t, void *, size_t);
int liblinux_pal_proxy_register(unsigned, fl_proxy_fn);
int liblinux_pal_proxy_handler(unsigned, void *, size_t, void *, size_t);
int liblinux_pal_copy_from_caller(void *, const void *, unsigned long);
int liblinux_pal_copy_to_caller(void *, const void *, unsigned long);
