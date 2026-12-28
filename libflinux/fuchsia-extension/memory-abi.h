// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <errno.h>
#include <string.h>

// Read one exact kB field from a bounded, non-NUL-terminated proc reply.
// In particular MemAvailable (including reclaimable pages) is not MemFree.
static inline uint64_t guest_mem_bytes(const char *p, size_t len, const char *name) {
    size_t key = strlen(name);
    while (len) {
        const char *nl = memchr(p, '\n', len);
        size_t n = nl ? (size_t)(nl - p) : len;
        if (n > key && !memcmp(p, name, key) && p[key] == ':') {
            size_t i = key + 1;
            while (i < n && (p[i] == ' ' || p[i] == '\t'))
                i++;
            uint64_t kb = 0;
            while (i < n && p[i] >= '0' && p[i] <= '9') {
                if (kb > (UINT64_MAX >> 10) / 10)
                    return 0;
                kb = kb * 10 + (p[i++] - '0');
            }
            return n - i == 3 && !memcmp(p + i, " kB", 3) && kb <= (UINT64_MAX >> 10)
                       ? kb << 10 : 0;
        }
        if (!nl)
            break;
        p += n + 1;
        len -= n + 1;
    }
    return 0;
}

// Same flag validation and capability order as Starnix sys_swapon.
static inline int guest_swap_check(int enable, uint32_t flags, int admin) {
    if (enable && (flags & ~0x7ffffu))
        return -EINVAL;
    return admin ? 0 : -EPERM;
}
