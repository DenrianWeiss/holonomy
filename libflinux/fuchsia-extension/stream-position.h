// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include "fl_abi.h"

// Linux AArch64 carries the complete offset in x3. Only the v2 vector
// calls accept -1 to request ordinary stream IO. No stream has a file
// position to update, including when RWF_APPEND is set.
static inline long stream_position_op(long nr, uint64_t offset, unsigned flags) {
    switch (nr) {
    case FL_lseek:
        return -29; // ESPIPE
    case FL_preadv2:
    case FL_pwritev2:
        if (offset == UINT64_MAX) {
            if (flags & ~0x17u) return -95; // unsupported flags incl. NOWAIT
            return nr == FL_preadv2 ? FL_readv : FL_writev;
        }
        __attribute__((fallthrough));
    case FL_pread64:
    case FL_pwrite64:
    case FL_preadv:
    case FL_pwritev:
        return (int64_t)offset < 0 ? -22 : -29;
    default:
        return nr;
    }
}
