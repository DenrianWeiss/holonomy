// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <zircon/errors.h>
#include <zircon/types.h>

static inline long socket_shutdown_validate(int is_socket, int pipe_end, long how, int connected) {
    if (!is_socket)
        return -ENOSYS;
    if (pipe_end)
        return -ENOTSOCK;
    if (how != 0 && how != 1 && how != 2)
        return -EINVAL;
    if (!connected)
        return -ENOTCONN;
    return 0;
}

static inline long socket_disposition_status(zx_status_t st) {
    if (st == ZX_OK)
        return 0;
    if (st == ZX_ERR_BAD_HANDLE)
        return -EBADF;
    if (st == ZX_ERR_INVALID_ARGS)
        return -EINVAL;
    if (st == ZX_ERR_BAD_STATE)
        return -ENOTCONN;
    return -EIO;
}

// Zircon socket I/O status to Linux errno/EOF (0 on success).
static inline long socket_io_status(long st, int reading) {
    if (st == ZX_OK)
        return 0;
    if (st == ZX_ERR_SHOULD_WAIT)
        return -EAGAIN;
    if (st == ZX_ERR_PEER_CLOSED || st == ZX_ERR_BAD_STATE)
        return reading ? 0 : -EPIPE;
    return -EIO;
}

static inline unsigned socket_rd_poll_revents(unsigned events, unsigned rd_shutdown) {
    return rd_shutdown ? events & (1u | 64u) : 0;
}
