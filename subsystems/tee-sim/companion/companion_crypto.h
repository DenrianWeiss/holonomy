// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "companion.h"

void fl_co_wipe(void *ptr, size_t size);
int fl_co_random(const struct fl_companion_provider *provider, void *out, size_t size);
void fl_co_sha256(const void *data, size_t size, uint8_t out[32]);
void fl_co_sha256_parts(const void *const *parts, const size_t *lengths,
                        size_t count, uint8_t out[32]);
void fl_co_hmac_sha256(const uint8_t key[32], const void *data, size_t size,
                       uint8_t out[32]);
int fl_co_hkdf_sha256(const void *salt, size_t salt_size,
                      const void *ikm, size_t ikm_size,
                      const void *info, size_t info_size,
                      void *out, size_t out_size);
int fl_co_hkdf_expand(const uint8_t prk[32], const void *info, size_t info_size,
                      void *out, size_t out_size);
int fl_co_p256_public(const uint8_t private_key[32], uint8_t public_key[65]);
int fl_co_p256_generate(const struct fl_companion_provider *provider,
                        uint8_t private_key[32], uint8_t public_key[65]);
int fl_co_p256_ecdh(const uint8_t private_key[32], const uint8_t peer_public[65],
                    uint8_t shared[32]);
int fl_co_p256_sign(const uint8_t private_key[32], const void *message, size_t size,
                    uint8_t signature[72], size_t *signature_size);
int fl_co_p256_verify(const uint8_t public_key[65], const void *message, size_t size,
                      const uint8_t *signature, size_t signature_size);
int fl_co_p256_sign_digest(const uint8_t private_key[32], const uint8_t digest[32],
                           uint8_t signature[72], size_t *signature_size);
int fl_co_p256_verify_digest(const uint8_t public_key[65], const uint8_t digest[32],
                             const uint8_t *signature, size_t signature_size);
int fl_co_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const void *aad, size_t aad_size,
                      const void *plain, size_t size,
                      uint8_t *cipher, uint8_t tag[16]);
int fl_co_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const void *aad, size_t aad_size,
                      const uint8_t *cipher, size_t size,
                      const uint8_t tag[16], uint8_t *plain);
bool fl_co_equal(const uint8_t *a, const uint8_t *b, size_t size);
