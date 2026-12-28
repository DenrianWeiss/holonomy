// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/cipher.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// OH storage_daemon uses both a random 96-bit IV and the full 512-bit
// prefix hash.
static inline bool fl_hks_nonce_valid(size_t size) {
    return size == 12 || size == 64;
}

void fl_hks_clear(void *data, size_t size);
int fl_hks_random_bytes(void *out, size_t size);
void fl_hks_sha256(const void *data, size_t size, uint8_t out[32]);
void fl_hks_hmac_sha256(const void *key, size_t key_size, const void *data, size_t size,
                        uint8_t out[32]);
int fl_hks_hkdf_sha256(const void *salt, size_t salt_size, const void *ikm, size_t ikm_size,
                       const void *info, size_t info_size, void *out, size_t out_size);
int fl_hks_hkdf_expand_sha256(const void *prk, size_t prk_size, const void *info, size_t info_size,
                              void *out, size_t out_size);
int fl_hks_gcm_encrypt(const void *key, size_t key_size, const void *nonce, size_t nonce_size,
                       const void *aad, size_t aad_size, void *data, size_t size, uint8_t tag[16]);
int fl_hks_gcm_decrypt(const void *key, size_t key_size, const void *nonce, size_t nonce_size,
                       const void *aad, size_t aad_size, void *data, size_t size,
                       const uint8_t tag[16]);
int fl_hks_p256_generate(uint8_t private_key[32], uint8_t public_key[65]);
int fl_hks_p256_public(const uint8_t private_key[32], uint8_t public_key[65]);
int fl_hks_p256_ecdh(const uint8_t private_key[32], const void *peer_public, size_t peer_size,
                     uint8_t shared[32]);
int fl_hks_p256_sign(const uint8_t private_key[32], const uint8_t hash[32],
                     void *signature, size_t *signature_size);
int fl_hks_p256_verify(const void *public_key, size_t public_size, const uint8_t hash[32],
                       const void *signature, size_t signature_size);

struct fl_hks_cbc {
    EVP_CIPHER_CTX *cipher;
    bool encrypt;
    uint32_t padding;
    size_t pending_len; // Input bytes not yet returned to HUKS.
    uint8_t held[16];  // Decrypted block released early by EVP on partial input.
    size_t held_len;
};

void fl_hks_cbc_cleanup(struct fl_hks_cbc *ctx);
// padding is FL_HKS_PADDING_NONE (0) or PKCS7/PKCS5 (5/4). Returns 0 on success.
int fl_hks_cbc_start(struct fl_hks_cbc *ctx, const void *key, size_t key_size,
                     uint32_t padding, bool encrypt, const uint8_t *iv, size_t iv_size);
size_t fl_hks_cbc_update_size(const struct fl_hks_cbc *ctx, size_t input_size);
// *out_size is capacity on entry. Returns 0, 1 on short buffer (state untouched),
// or negative error.
int fl_hks_cbc_update(struct fl_hks_cbc *ctx, void *out, size_t *out_size,
                      const void *input, size_t input_size);
// Same return convention; -2 bad block alignment, -3 bad PKCS#7 padding.
int fl_hks_cbc_finish(struct fl_hks_cbc *ctx, void *out, size_t *out_size,
                      const void *input, size_t input_size);
