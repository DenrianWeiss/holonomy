// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

enum { FB_EDID_MAX = 512 };
// virtio_gpu_resp_edid has a 1024-byte payload. Only pass complete EDID
// blocks covered by the base block's extension count. DKMD accepts <= 512.
static inline unsigned fb_edid_length(const uint8_t *data, unsigned n) {
    if (n < 128 || n > 1024 || data[0] || data[7])
        return 0;
    for (unsigned i = 1; i < 7; ++i)
        if (data[i] != 255)
            return 0;
    unsigned length = (1u + data[126]) * 128;
    if (length > n || length > FB_EDID_MAX)
        return 0;
    for (unsigned i = 0; i < length; i += 128) {
        uint8_t sum = 0;
        for (unsigned j = 0; j < 128; ++j)
            sum += data[i + j];
        if (sum)
            return 0;
    }
    return length;
}
