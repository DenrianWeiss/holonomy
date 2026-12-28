// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdatomic.h>
#include <zircon/types.h>
enum { FL_TRACE_SLOT = 58, FL_TRACE_MAX = 4096, FL_TRACE_PORT = 6 };
extern _Atomic zx_handle_t fl_trace_writer;
