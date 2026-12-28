// SPDX-License-Identifier: GPL-2.0-only
#include "trace-port.h"
#include <zircon/syscalls.h>

_Atomic zx_handle_t fl_trace_writer;
extern zx_status_t __real_zx_debug_write(const char *, size_t);

// Kernel diagnostics and the early boot path still use PL011. A datagram
// is either queued whole or not queued at all. Never block a producer on
// a full trace socket, or replay a partially written record.
zx_status_t __wrap_zx_debug_write(const char *bytes, size_t size) {
    zx_handle_t writer = atomic_load_explicit(&fl_trace_writer, memory_order_acquire);
    if (writer && size && size <= FL_TRACE_MAX) {
        size_t sent;
        if (!zx_socket_write(writer, 0, bytes, size, &sent))
            return ZX_OK;
    }
    return __real_zx_debug_write(bytes, size);
}
