// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>
#include <errno.h>

// Linux 6.6 drivers/usb/gadget/function/f_fs.c. This virtual UDC supports
// one vendor interface with a bulk OUT/IN pair per transport. Do not silently
// accept isochronous, interrupt, control, or unsupported composite functions.
struct ffs_profile {
    uint8_t ep[2][7];
    unsigned strings, speeds;
};
static inline uint16_t ffs_u16(const uint8_t *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}
static inline uint32_t ffs_u32(const uint8_t *p) {
    return ffs_u16(p) | ((uint32_t)ffs_u16(p + 2) << 16);
}
static inline int ffs_parse_descriptors(const uint8_t *p, size_t n, struct ffs_profile *out) {
    if (n < 16 || ffs_u32(p + 4) != n)
        return -EINVAL;
    unsigned magic = ffs_u32(p);
    if (magic != 1 && magic != 3)
        return -EINVAL;
    unsigned flags = magic == 1 ? 3 : ffs_u32(p + 8);
    if (flags & ~255u)
        return -ENOSYS;
    if (flags & ~15u)
        return -EOPNOTSUPP;
    size_t pos = magic == 1 ? 8 : 12;
    unsigned counts[4] = {0};
    for (unsigned i = 0; i < 4; ++i) {
        if (!(flags & (1u << i)))
            continue;
        if (n - pos < 4)
            return -EINVAL;
        counts[i] = ffs_u32(p + pos);
        pos += 4;
    }
    struct ffs_profile profile = {0};
    for (unsigned speed = 0; speed < 3; ++speed) {
        if (!counts[speed])
            continue;
        if (counts[speed] != (speed == 2 ? 5u : 3u))
            return -EOPNOTSUPP;
        if (n - pos < 9 || p[pos] != 9 || p[pos+1] != 4 || p[pos+2] || p[pos+3] ||
            p[pos+4] != 2 || p[pos+5] != 255)
            return -EINVAL;
        if (profile.strings < p[pos+8])
            profile.strings = p[pos+8];
        pos += 9;
        for (unsigned ep = 0; ep < 2; ++ep) {
            if (n - pos < 7 || p[pos] != 7 || p[pos+1] != 5 || (p[pos+3] & 3) != 2)
                return -EINVAL;
            unsigned addr = p[pos+2], packet = ffs_u16(p + pos + 4);
            if (!(addr & 15) || (addr & 0x70) || (ep && !((addr ^ profile.ep[0][2]) & 128)) ||
                (profile.speeds && profile.ep[ep][2] != addr))
                return -EINVAL;
            unsigned max = speed == 2 ? 1024 : speed ? 512 : 64;
            if (packet > max || (packet && (packet & (packet - 1))))
                return -EINVAL;
            memcpy(profile.ep[ep], p + pos, 7);
            if (!packet) {
                profile.ep[ep][4] = (uint8_t)max;
                profile.ep[ep][5] = max >> 8;
            }
            pos += 7;
            if (speed == 2) {
                if (n - pos < 6 || p[pos] != 6 || p[pos+1] != 48 || p[pos+2] > 15)
                    return -EINVAL;
                pos += 6;
            }
        }
        profile.speeds |= 1u << speed;
    }
    if (!profile.speeds)
        return -EINVAL;
    // The Android legacy ADB v2 blob carries a Microsoft extended compatible
    // ID (wIndex 4). Check every record, including its little-endian length.
    for (unsigned i = 0; i < counts[3]; ++i) {
        if (n - pos < 11)
            return -EINVAL;
        uint32_t len = ffs_u32(p + pos + 1);
        if (ffs_u16(p + pos + 7) != 4)
            return -EOPNOTSUPP;
        if (len > n - pos || len != 11u + p[pos+9] * 24u || p[pos] || p[pos+10])
            return -EINVAL;
        pos += len;
    }
    if (pos != n)
        return -EINVAL;
    *out = profile;
    return 0;
}
static inline int ffs_parse_strings(const uint8_t *p, size_t n, unsigned need) {
    if (n < 16 || ffs_u32(p) != 2 || ffs_u32(p + 4) != n)
        return -EINVAL;
    unsigned count = ffs_u32(p + 8), langs = ffs_u32(p + 12);
    if ((!count != !langs) || count < need || count > n || langs > n/2)
        return -EINVAL;
    size_t pos = 16;
    for (unsigned lang = 0; lang < langs; ++lang) {
        if (n - pos < 2)
            return -EINVAL;
        pos += 2;
        for (unsigned i = 0; i < count; ++i) {
            const uint8_t *z = memchr(p + pos, 0, n - pos);
            if (!z)
                return -EINVAL;
            pos = (size_t)(z - p) + 1;
        }
    }
    return pos == n ? 0 : -EINVAL;
}
