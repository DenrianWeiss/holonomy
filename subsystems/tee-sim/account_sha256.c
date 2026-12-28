// SPDX-License-Identifier: GPL-2.0-only
#include "account_sha256.h"
#include <string.h>

static const uint32_t round_constants[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};
static uint32_t rotate(uint32_t x, unsigned n) { return x >> n | x << (32 - n); }
static uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static void store32(uint8_t *p, uint32_t x) {
    p[0] = x >> 24; p[1] = x >> 16; p[2] = x >> 8; p[3] = x;
}
static void transform(struct fl_account_sha256 *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i)
        w[i] = load32(block + 4 * i);
    for (unsigned i = 16; i < 64; ++i) {
        uint32_t a = w[i - 15], b = w[i - 2];
        uint32_t s0 = rotate(a, 7) ^ rotate(a, 18) ^ (a >> 3);
        uint32_t s1 = rotate(b, 17) ^ rotate(b, 19) ^ (b >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t s1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + choose + round_constants[i] + w[i];
        uint32_t s0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + majority;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
    memset(w, 0, sizeof w);
}
void fl_account_sha256_init(struct fl_account_sha256 *ctx) {
    static const uint32_t initial[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19,
    };
    memset(ctx, 0, sizeof *ctx);
    memcpy(ctx->state, initial, sizeof initial);
}
void fl_account_sha256_update(struct fl_account_sha256 *ctx, const void *data, size_t size) {
    const uint8_t *p = data;
    ctx->bytes += size;
    while (size) {
        size_t n = 64 - ctx->used;
        if (n > size)
            n = size;
        memcpy(ctx->block + ctx->used, p, n);
        ctx->used += n;
        p += n;
        size -= n;
        if (ctx->used == 64) {
            transform(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}
void fl_account_sha256_final(struct fl_account_sha256 *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->bytes * 8;
    uint8_t pad = 0x80;
    fl_account_sha256_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx->used != 56)
        fl_account_sha256_update(ctx, &zero, 1);
    uint8_t length[8];
    for (unsigned i = 0; i < 8; ++i)
        length[i] = bits >> (56 - 8 * i);
    fl_account_sha256_update(ctx, length, sizeof length);
    for (unsigned i = 0; i < 8; ++i)
        store32(out + 4 * i, ctx->state[i]);
    memset(ctx, 0, sizeof *ctx);
}
void fl_account_hmac_sha256(const uint8_t key[32], const void *data, size_t size, uint8_t out[32]) {
    uint8_t inner_pad[64], outer_pad[64], inner[32];
    for (unsigned i = 0; i < 64; ++i) {
        uint8_t k = i < 32 ? key[i] : 0;
        inner_pad[i] = k ^ 0x36;
        outer_pad[i] = k ^ 0x5c;
    }
    struct fl_account_sha256 ctx;
    fl_account_sha256_init(&ctx);
    fl_account_sha256_update(&ctx, inner_pad, sizeof inner_pad);
    fl_account_sha256_update(&ctx, data, size);
    fl_account_sha256_final(&ctx, inner);
    fl_account_sha256_init(&ctx);
    fl_account_sha256_update(&ctx, outer_pad, sizeof outer_pad);
    fl_account_sha256_update(&ctx, inner, sizeof inner);
    fl_account_sha256_final(&ctx, out);
    memset(inner_pad, 0, sizeof inner_pad);
    memset(outer_pad, 0, sizeof outer_pad);
    memset(inner, 0, sizeof inner);
}
