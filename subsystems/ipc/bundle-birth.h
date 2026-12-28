// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Only the stable fields exposed by bundle_fill_resp. Private volume objects
// have no guest-writable file handle. Never retain a positive verity assertion.
// The owning entry resets on replacement and retires this value before the
// first mutating RPC (including failed mutations). Access under gate only.
struct bundle_birth {
    uint64_t ino, blocks, attributes, mask;
    uint32_t flags;
};

static inline struct bundle_birth bundle_birth_info(const uint64_t *st, uint32_t flags,
                                                      uint32_t reserved, uint64_t size) {
    if (reserved || !st[4] || st[7] != size || ((st[2] | flags) & 0x100000u))
        return (struct bundle_birth){0};
    return (struct bundle_birth){st[4], st[16], st[2], st[3], flags};
}
