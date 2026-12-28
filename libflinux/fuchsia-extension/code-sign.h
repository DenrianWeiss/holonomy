// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#define FL_ENABLE_CODE_SIGN 0x408066c8U
// Huawei fsverity_u.h code_sign_enable_arg, ARM64. Pointer fields are
// meaningful only in the address space where the structure was constructed.
struct fl_sign_arg {
    uint32_t version, algorithm, block_size, salt_size;
    uint64_t salt_ptr;
    uint32_t sig_size, reserved1;
    uint64_t sig_ptr, reserved2[5];
    uint32_t reserved3, page_bits;
    uint64_t page_offset, tree_offset, root_ptr, data_size;
    uint32_t flags, cs_version;
};
_Static_assert(sizeof(struct fl_sign_arg) == 128 &&
               offsetof(struct fl_sign_arg, page_bits) == 84 &&
               offsetof(struct fl_sign_arg, root_ptr) == 104 &&
               offsetof(struct fl_sign_arg, cs_version) == 124, "ARM64 code sign ABI");

// Operation 10. The salt, signature and optional root follow in that order.
// Zero, unknown and oversized fields never trigger an unsigned retry.
struct fl_sign_request {
    uint32_t version, algorithm, block_size, salt_size, sig_size, page_bits;
    uint64_t page_offset, tree_offset, data_size;
    uint32_t flags, cs_version;
    unsigned char data[4040];
};
_Static_assert(sizeof(struct fl_sign_request) == 4096, "one volume packet");

static inline unsigned fl_sign_root_size(const struct fl_sign_request *s) {
    return !(s->flags & 1) ? 0 : s->algorithm == 1 ? 32 : 64;
}

static inline int fl_sign_validate(const struct fl_sign_request *s, uint64_t size) {
    if (s->version != 1 || s->cs_version > UINT8_MAX || s->flags & ~1u ||
        (s->algorithm != 1 && s->algorithm != 2) ||
        s->block_size < 1024 || s->block_size > 4096 ||
        (s->block_size & (s->block_size - 1)) || s->tree_offset % s->block_size ||
        s->data_size > size || s->tree_offset > size || s->page_offset > s->data_size ||
        ((uint64_t)s->page_bits + 7) / 8 > s->data_size - s->page_offset)
        return -EINVAL;
    if (!s->cs_version && (s->flags || s->page_bits || s->page_offset || s->tree_offset ||
                           (s->data_size && s->data_size != size)))
        return -EINVAL;
    if (!s->sig_size)
        return -ENODATA;
    if (s->salt_size > 32 ||
        s->sig_size > sizeof s->data - s->salt_size - fl_sign_root_size(s))
        return -EMSGSIZE;
    return 0;
}

// Private operations 25 and 26. Concatenated names have no terminators.
struct fl_chain_request {
    uint32_t subject, issuer, type, depth;
    unsigned char names[4080];
};
_Static_assert(sizeof(struct fl_chain_request) == 4096, "chain message");
