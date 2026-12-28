// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

// An EOF inside a page leaves the final partial page accessible. Later
// pages of an existing shared mapping become accessible again on growth.
static inline int fl_ws_beyond_eof(uint64_t offset, uint64_t eof) {
    return (offset & ~UINT64_C(4095)) >= eof;
}
