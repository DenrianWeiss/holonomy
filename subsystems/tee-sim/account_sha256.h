// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

struct fl_account_sha256 {
    uint32_t state[8];
    uint64_t bytes;
    uint8_t block[64];
    size_t used;
};
void fl_account_sha256_init(struct fl_account_sha256 *ctx);
void fl_account_sha256_update(struct fl_account_sha256 *ctx, const void *data, size_t size);
void fl_account_sha256_final(struct fl_account_sha256 *ctx, uint8_t out[32]);
void fl_account_hmac_sha256(const uint8_t key[32], const void *data, size_t size, uint8_t out[32]);
