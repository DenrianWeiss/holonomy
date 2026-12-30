// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>

// Guest Linux flags, independent of the host's sys/socket.h. In af_unix.c
// only OOB needs a separate transport. Routing, neighbour and cork hints
// have no local action. Never pass raw guest flags to a Zircon syscall.
enum {
    FL_UNIX_OOB = 1, FL_UNIX_PEEK = 2, FL_UNIX_TRUNC = 32, FL_UNIX_DONTWAIT = 64,
    FL_UNIX_WAITALL = 256, FL_UNIX_NOSIGNAL = 16384, FL_UNIX_CLOEXEC = 0x40000000
};
static inline unsigned unix_io_flags(unsigned raw, int reading, int record) {
    unsigned flags = raw & (FL_UNIX_OOB | FL_UNIX_DONTWAIT);
    if (!reading)
        return flags | (raw & FL_UNIX_NOSIGNAL);
    return flags | (raw & (FL_UNIX_PEEK | FL_UNIX_CLOEXEC |
                           (record ? FL_UNIX_TRUNC : FL_UNIX_WAITALL)));
}

// recvmsg returns MSG_CMSG_CLOEXEC and output flags, never the input
// PEEK, WAITALL or DONTWAIT. A short record sets TRUNC even on a peek.
static inline unsigned unix_recv_flags(unsigned flags, int truncated) {
    return (flags & FL_UNIX_CLOEXEC) | (truncated ? FL_UNIX_TRUNC : 0);
}
static inline size_t unix_record_result(unsigned flags, size_t copied, size_t record_size) {
    return (flags & FL_UNIX_TRUNC) && copied < record_size ? record_size : copied;
}

static inline int socket_send_sigpipe(unsigned kind, unsigned flags) {
    return kind == 1 && !(flags & FL_UNIX_NOSIGNAL);
}

static inline int pipe_write_sigpipe(unsigned end, int write_call) {
    return end == 2 && write_call;
}
