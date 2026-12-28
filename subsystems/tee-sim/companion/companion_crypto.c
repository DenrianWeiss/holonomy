// SPDX-License-Identifier: GPL-2.0-only
#include "companion_crypto.h"
#include "../huks/crypto/crypto.h"
#include <string.h>

void fl_co_wipe(void *ptr, size_t size) {
    volatile uint8_t *p = ptr;
    while (size--)
        *p++ = 0;
}

int fl_co_random(const struct fl_companion_provider *provider, void *out, size_t size) {
    if (!provider || !provider->random || (size && !out))
        return -1;
    if (size && provider->random(provider->context, out, size))
        return -1;
    return 0;
}

void fl_co_sha256(const void *data, size_t size, uint8_t out[32]) {
    static const uint8_t empty;
    if (!data && size) {
        memset(out, 0, 32);
        return;
    }
    fl_hks_sha256(data ? data : &empty, size, out);
}

void fl_co_sha256_parts(const void *const *parts, const size_t *lengths,
                        size_t count, uint8_t out[32]) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    for (size_t i = 0; i < count; ++i) {
        if (lengths[i] && !parts[i]) {
            memset(out, 0, 32);
            fl_co_wipe(&ctx, sizeof ctx);
            return;
        }
        if (lengths[i])
            SHA256_Update(&ctx, parts[i], lengths[i]);
    }
    SHA256_Final(out, &ctx);
    fl_co_wipe(&ctx, sizeof ctx);
}

void fl_co_hmac_sha256(const uint8_t key[32], const void *data, size_t size,
                       uint8_t out[32]) {
    fl_hks_hmac_sha256(key, 32, data, size, out);
}

int fl_co_hkdf_sha256(const void *salt, size_t salt_size,
                      const void *ikm, size_t ikm_size,
                      const void *info, size_t info_size,
                      void *out, size_t out_size) {
    if (out_size > 255u * 32u)
        return -1;
    if (fl_hks_hkdf_sha256(salt, salt_size, ikm, ikm_size, info, info_size,
                           out, out_size))
        return -1;
    return 0;
}

int fl_co_hkdf_expand(const uint8_t prk[32], const void *info, size_t info_size,
                      void *out, size_t out_size) {
    if (!prk || out_size > 255u * 32u)
        return -1;
    if (fl_hks_hkdf_expand_sha256(prk, 32, info, info_size, out, out_size))
        return -1;
    return 0;
}

int fl_co_p256_public(const uint8_t private_key[32], uint8_t public_key[65]) {
    if (!private_key || !public_key)
        return -1;
    return fl_hks_p256_public(private_key, public_key) ? -1 : 0;
}

int fl_co_p256_generate(const struct fl_companion_provider *provider,
                        uint8_t private_key[32], uint8_t public_key[65]) {
    if (!provider || !private_key || !public_key)
        return -1;
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        if (fl_co_random(provider, private_key, 32))
            break;
        if (!fl_co_p256_public(private_key, public_key))
            return 0;
    }
    fl_co_wipe(private_key, 32);
    fl_co_wipe(public_key, 65);
    return -1;
}

int fl_co_p256_ecdh(const uint8_t private_key[32], const uint8_t peer_public[65],
                    uint8_t shared[32]) {
    if (!private_key || !peer_public || !shared)
        return -1;
    if (peer_public[0] != 4)
        return -1;
    return fl_hks_p256_ecdh(private_key, peer_public, 65, shared) ? -1 : 0;
}

int fl_co_p256_sign_digest(const uint8_t private_key[32], const uint8_t digest[32],
                           uint8_t signature[72], size_t *signature_size) {
    if (!private_key || !digest || !signature || !signature_size)
        return -1;
    uint8_t buffer[80];
    size_t length = sizeof buffer;
    int rc = fl_hks_p256_sign(private_key, digest, buffer, &length);
    if (rc || length > 72) {
        fl_co_wipe(buffer, sizeof buffer);
        return -1;
    }
    memcpy(signature, buffer, length);
    *signature_size = length;
    fl_co_wipe(buffer, sizeof buffer);
    return 0;
}

int fl_co_p256_verify_digest(const uint8_t public_key[65], const uint8_t digest[32],
                             const uint8_t *signature, size_t signature_size) {
    if (!public_key || !digest || !signature || !signature_size ||
        public_key[0] != 4 || signature_size > 72)
        return -1;
    return fl_hks_p256_verify(public_key, 65, digest, signature, signature_size) ? 0 : -1;
}

int fl_co_p256_sign(const uint8_t private_key[32], const void *message, size_t size,
                    uint8_t signature[72], size_t *signature_size) {
    if (!private_key || (!message && size) || !signature || !signature_size)
        return -1;
    uint8_t hash[32];
    fl_co_sha256(message, size, hash);
    int rc = fl_co_p256_sign_digest(private_key, hash, signature, signature_size);
    fl_co_wipe(hash, sizeof hash);
    return rc;
}

int fl_co_p256_verify(const uint8_t public_key[65], const void *message, size_t size,
                      const uint8_t *signature, size_t signature_size) {
    if (!public_key || (!message && size) || !signature || !signature_size)
        return -1;
    uint8_t hash[32];
    fl_co_sha256(message, size, hash);
    int rc = fl_co_p256_verify_digest(public_key, hash, signature, signature_size);
    fl_co_wipe(hash, sizeof hash);
    return rc;
}

int fl_co_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const void *aad, size_t aad_size,
                      const void *plain, size_t size,
                      uint8_t *cipher, uint8_t tag[16]) {
    if (!key || !nonce || !tag || (!plain && size) || (!cipher && size) ||
        (!aad && aad_size))
        return -1;
    if (size && plain != cipher)
        memmove(cipher, plain, size);
    return fl_hks_gcm_encrypt(key, 32, nonce, 12, aad, aad_size, cipher, size, tag)
               ? -1 : 0;
}

int fl_co_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const void *aad, size_t aad_size,
                      const uint8_t *cipher, size_t size,
                      const uint8_t tag[16], uint8_t *plain) {
    if (!key || !nonce || !tag || (!cipher && size) || (!plain && size) ||
        (!aad && aad_size))
        return -1;
    if (size && cipher != plain)
        memmove(plain, cipher, size);
    return fl_hks_gcm_decrypt(key, 32, nonce, 12, aad, aad_size, plain, size, tag)
               ? -1 : 0;
}

bool fl_co_equal(const uint8_t *a, const uint8_t *b, size_t size) {
    uint8_t different = 0;
    for (size_t i = 0; i < size; ++i)
        different |= a[i] ^ b[i];
    return different == 0;
}
