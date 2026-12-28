// SPDX-License-Identifier: GPL-2.0-only
#include "huks.h"
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#ifndef OPENSSL_IS_BORINGSSL
#include <openssl/core_names.h>
#endif
#include <string.h>

static void store32(uint8_t *p, uint32_t n) {
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (uint8_t)(n >> (8 * i));
}

// The HUKS wire format is five little-endian words followed by unsigned
// big-endian n, e and d without a prefix byte or leading zeroes.
static int encode(uint32_t bits, uint8_t *dest, size_t cap, size_t *written,
                  const BIGNUM *n, const BIGNUM *e, const BIGNUM *d) {
    if (!n || !e || !d || (unsigned)BN_num_bits(n) != bits ||
        BN_get_word(e) != RSA_F4 || BN_is_zero(d) || BN_is_negative(d))
        return -1;
    size_t nl = BN_num_bytes(n), el = BN_num_bytes(e), dl = BN_num_bytes(d);
    size_t total = 20 + nl + el + dl;
    if (el != 3 || dl > nl || total > cap)
        return -1;
    uint8_t data[20 + 2 * 512 + 3];
    store32(data, 1);
    store32(data + 4, bits);
    store32(data + 8, (uint32_t)nl);
    store32(data + 12, (uint32_t)el);
    store32(data + 16, (uint32_t)dl);
    int rc = -1;
    if ((size_t)BN_bn2bin(n, data + 20) == nl &&
        (size_t)BN_bn2bin(e, data + 20 + nl) == el &&
        (size_t)BN_bn2bin(d, data + 20 + nl + el) == dl) {
        memcpy(dest, data, total);
        *written = total;
        rc = 0;
    }
    OPENSSL_cleanse(data, sizeof data);
    return rc;
}

int iz_rsa_generate(uint32_t bits, uint8_t *material, size_t capacity, size_t *written) {
    if (!material || !written || (bits != 2048 && bits != 3072 && bits != 4096) ||
        capacity < 24 + bits / 8)
        return -1;
    int rc = -1;
#ifdef OPENSSL_IS_BORINGSSL
    RSA *key = RSA_new();
    BIGNUM *exponent = BN_new();
    const BIGNUM *n = NULL, *e = NULL, *d = NULL;
    if (key && exponent && BN_set_word(exponent, RSA_F4) &&
        RSA_generate_key_ex(key, (int)bits, exponent, NULL) && RSA_check_key(key)) {
        RSA_get0_key(key, &n, &e, &d);
        rc = encode(bits, material, capacity, written, n, e, d);
    }
    RSA_free(key);
    BN_free(exponent);
#else
    EVP_PKEY *key = EVP_RSA_gen(bits);
    EVP_PKEY_CTX *check = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
    BIGNUM *n = NULL, *e = NULL, *d = NULL;
    if (check && EVP_PKEY_pairwise_check(check) == 1 &&
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n) &&
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e) &&
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_D, &d))
        rc = encode(bits, material, capacity, written, n, e, d);
    BN_clear_free(d);
    BN_free(e);
    BN_free(n);
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(key);
#endif
    return rc;
}
