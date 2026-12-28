// SPDX-License-Identifier: GPL-2.0-only
#ifdef FL_SHA256_HOST_TEST
#include <stdint.h>
typedef uint8_t u8;
typedef uint32_t u32;
#define EXPORT_SYMBOL(x)
#else
#include <crypto/sha2.h>
#include <linux/export.h>
#include <linux/types.h>
#endif

// Vendor tree ships sha2-ce-glue.c's non-SIMD fallback reference to
// sha256_block_data_order without arch/arm64/crypto/sha256-core.S. Implement
// the full FIPS 180-4 SHA-256 block compression for that fallback; the normal
// fs-verity process-context path uses sha2_ce_transform CE instructions.
static u32 fl_sha_ror(u32 x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

void sha256_block_data_order(u32 *digest, const void *data, unsigned int num_blks) {
    static const u32 k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };
    const u8 *p = data;
    while (num_blks--) {
        u32 w[64];
        u32 a = digest[0], b = digest[1], c = digest[2], d = digest[3];
        u32 e = digest[4], f = digest[5], g = digest[6], h = digest[7];
        for (unsigned i = 0; i < 16; ++i)
            w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) |
                   ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
        for (unsigned i = 16; i < 64; ++i) {
            u32 s0 = fl_sha_ror(w[i - 15], 7) ^ fl_sha_ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
            u32 s1 = fl_sha_ror(w[i - 2], 17) ^ fl_sha_ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        for (unsigned i = 0; i < 64; ++i) {
            u32 s1 = fl_sha_ror(e, 6) ^ fl_sha_ror(e, 11) ^ fl_sha_ror(e, 25);
            u32 ch = (e & f) ^ (~e & g);
            u32 t1 = h + s1 + ch + k[i] + w[i];
            u32 s0 = fl_sha_ror(a, 2) ^ fl_sha_ror(a, 13) ^ fl_sha_ror(a, 22);
            u32 maj = (a & b) ^ (a & c) ^ (b & c);
            u32 t2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        digest[0] += a;
        digest[1] += b;
        digest[2] += c;
        digest[3] += d;
        digest[4] += e;
        digest[5] += f;
        digest[6] += g;
        digest[7] += h;
        p += 64;
    }
}
EXPORT_SYMBOL(sha256_block_data_order);
