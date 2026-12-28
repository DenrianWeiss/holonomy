// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
// A mapped writer has no commit protocol. Keep presenting on every vblank
// once such a writer exists. Before takeover the console also writes freely.
static inline int fb_needs_transfer(uint32_t previous, uint32_t current,
                                    int waking, int direct) {
    return !current || current != previous || waking || direct;
}
