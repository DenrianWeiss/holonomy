#pragma once
#include <zircon/syscalls.h>

// zx_channel_write consumes handles only on success. Keep *count unchanged on
// failure so the caller retains ownership and can close every batch handle.
static inline zx_status_t fork_send_batch(zx_handle_t channel, const zx_handle_t *batch,
                                          unsigned *count) {
    unsigned n = *count;
    if (!n)
        return ZX_OK;
    zx_status_t status = zx_channel_write(channel, 0, NULL, 0, batch, n);
    if (!status)
        *count = 0;
    return status;
}
