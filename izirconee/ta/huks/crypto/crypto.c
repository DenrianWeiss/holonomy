// SPDX-License-Identifier: GPL-2.0-only
#include "crypto.h"
#include <limits.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/hkdf.h>
#include <openssl/nid.h>
#include <stdlib.h>
#include <string.h>
#ifdef __Fuchsia__
#include <zircon/syscalls.h>
#else
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

void fl_hks_clear(void *data, size_t size) {
    volatile uint8_t *p = data;
    while (size--)
        *p++ = 0;
}

int fl_hks_random_bytes(void *out, size_t size) {
    if (size && !out)
        return -1;
#ifdef __Fuchsia__
    zx_cprng_draw(out, size);
    return 0;
#elif defined(__APPLE__)
    arc4random_buf(out, size);
    return 0;
#elif defined(__linux__)
    uint8_t *p = out;
    size_t left = size;
    while (left) {
        ssize_t n = getrandom(p, left, 0);
        if (n <= 0)
            return -1;
        p += n;
        left -= (size_t)n;
    }
    return 0;
#else
    (void)out;
    (void)size;
    return -1;
#endif
}

void fl_hks_sha256(const void *data, size_t size, uint8_t out[32]) {
    if ((!data && size) || !SHA256(data, size, out))
        memset(out, 0, 32);
}

void fl_hks_hmac_sha256(const void *key, size_t key_size, const void *data, size_t size,
                        uint8_t out[32]) {
    unsigned len;
    if ((!key && key_size) || (!data && size) ||
        !HMAC(EVP_sha256(), key, key_size, data, size, out, &len) || len != 32)
        memset(out, 0, 32);
}

int fl_hks_hkdf_sha256(const void *salt, size_t salt_size, const void *ikm, size_t ikm_size,
                       const void *info, size_t info_size, void *out, size_t out_size) {
    if ((!salt && salt_size) || (!ikm && ikm_size) || (!info && info_size) ||
        (!out && out_size) || out_size > 255 * 32)
        return -1;
    return HKDF(out, out_size, EVP_sha256(), ikm, ikm_size, salt, salt_size,
                info, info_size) ? 0 : -1;
}

int fl_hks_hkdf_expand_sha256(const void *prk, size_t prk_size, const void *info, size_t info_size,
                              void *out, size_t out_size) {
    if (!prk || prk_size < 32 || (!info && info_size) || (!out && out_size) ||
        out_size > 255 * 32)
        return -1;
    return HKDF_expand(out, out_size, EVP_sha256(), prk, prk_size, info, info_size) ? 0 : -1;
}

// EVP permits the 64-byte IVs used by storage_daemon as well as 12-byte IVs.
static EVP_CIPHER_CTX *fl_hks_gcm_init(bool encrypt, const void *key, size_t key_size,
                                        const void *nonce, size_t nonce_size,
                                        const void *aad, size_t aad_size) {
    if (!key || !nonce || !fl_hks_nonce_valid(nonce_size) || (!aad && aad_size) || aad_size > INT_MAX)
        return NULL;
    const EVP_CIPHER *cipher;
    switch (key_size) {
    case 16: cipher = EVP_aes_128_gcm(); break;
    case 24: cipher = EVP_aes_192_gcm(); break;
    case 32: cipher = EVP_aes_256_gcm(); break;
    default: return NULL;
    }
    int n;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx || !EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, encrypt) ||
        !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)nonce_size, NULL) ||
        !EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, -1) ||
        (aad_size && !EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aad_size))) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static bool fl_hks_gcm_run(EVP_CIPHER_CTX *ctx, void *data, size_t size) {
    int n;
    return ctx && (!size || (data && size <= INT_MAX &&
           EVP_CipherUpdate(ctx, data, &n, data, (int)size) && n == (int)size));
}

static bool fl_hks_gcm_finish(EVP_CIPHER_CTX *ctx, bool encrypt, uint8_t tag[16]) {
    uint8_t tail[EVP_MAX_BLOCK_LENGTH];
    int n;
    return ctx && tag &&
           (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag)) &&
           EVP_CipherFinal_ex(ctx, tail, &n) && n == 0 &&
           (!encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag));
}

int fl_hks_gcm_encrypt(const void *key, size_t key_size, const void *nonce, size_t nonce_size,
                       const void *aad, size_t aad_size, void *data, size_t size, uint8_t tag[16]) {
    if (!tag)
        return -1;
    EVP_CIPHER_CTX *ctx = fl_hks_gcm_init(true, key, key_size, nonce, nonce_size, aad, aad_size);
    bool ok = fl_hks_gcm_run(ctx, data, size) && fl_hks_gcm_finish(ctx, true, tag);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

int fl_hks_gcm_decrypt(const void *key, size_t key_size, const void *nonce, size_t nonce_size,
                       const void *aad, size_t aad_size, void *data, size_t size,
                       const uint8_t tag[16]) {
    if (!tag || (!data && size) || size > INT_MAX)
        return -1;
    uint8_t expected[16];
    memcpy(expected, tag, sizeof expected);
    EVP_CIPHER_CTX *ctx = fl_hks_gcm_init(false, key, key_size, nonce, nonce_size, aad, aad_size);
    if (!ctx)
        return -1;
    bool ok = fl_hks_gcm_run(ctx, data, size) && fl_hks_gcm_finish(ctx, false, expected);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok)
        fl_hks_clear(data, size);
    return ok ? 0 : -1;
}

static EC_KEY *fl_hks_p256_private(const uint8_t raw[32]) {
    if (!raw)
        return NULL;
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *scalar = BN_bin2bn(raw, 32, NULL);
    const EC_GROUP *group = key ? EC_KEY_get0_group(key) : NULL;
    EC_POINT *pub = group ? EC_POINT_new(group) : NULL;
    if (!pub || !scalar || BN_is_zero(scalar) ||
        BN_cmp(scalar, EC_GROUP_get0_order(group)) >= 0 ||
        !EC_KEY_set_private_key(key, scalar) ||
        !EC_POINT_mul(group, pub, scalar, NULL, NULL, NULL) ||
        !EC_KEY_set_public_key(key, pub)) {
        EC_KEY_free(key);
        key = NULL;
    }
    EC_POINT_free(pub);
    BN_clear_free(scalar);
    return key;
}

static EC_KEY *fl_hks_p256_peer(const uint8_t *raw, size_t size) {
    if (!raw || size != 65 || raw[0] != 4)
        return NULL;
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!key || !EC_KEY_oct2key(key, raw, size, NULL) || !EC_KEY_check_key(key)) {
        EC_KEY_free(key);
        return NULL;
    }
    return key;
}

static bool fl_hks_p256_export(const EC_KEY *key, uint8_t out[65]) {
    return key && out && EC_POINT_point2oct(EC_KEY_get0_group(key), EC_KEY_get0_public_key(key),
                                           POINT_CONVERSION_UNCOMPRESSED, out, 65, NULL) == 65;
}

int fl_hks_p256_public(const uint8_t private_key[32], uint8_t public_key[65]) {
    EC_KEY *key = fl_hks_p256_private(private_key);
    bool ok = fl_hks_p256_export(key, public_key);
    EC_KEY_free(key);
    return ok ? 0 : -1;
}

int fl_hks_p256_generate(uint8_t private_key[32], uint8_t public_key[65]) {
    if (!private_key || !public_key)
        return -1;
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    bool ok = key && EC_KEY_generate_key(key) && fl_hks_p256_export(key, public_key) &&
              BN_bn2bin_padded(private_key, 32, EC_KEY_get0_private_key(key));
    EC_KEY_free(key);
    if (!ok) {
        fl_hks_clear(private_key, 32);
        fl_hks_clear(public_key, 65);
    }
    return ok ? 0 : -1;
}

int fl_hks_p256_ecdh(const uint8_t private_key[32], const void *peer_public, size_t peer_size,
                     uint8_t shared[32]) {
    if (!shared)
        return -1;
    EC_KEY *key = fl_hks_p256_private(private_key);
    EC_KEY *peer = fl_hks_p256_peer(peer_public, peer_size);
    bool ok = key && peer && ECDH_compute_key(shared, 32, EC_KEY_get0_public_key(peer), key, NULL) == 32;
    EC_KEY_free(peer);
    EC_KEY_free(key);
    if (!ok)
        fl_hks_clear(shared, 32);
    return ok ? 0 : -1;
}

int fl_hks_p256_sign(const uint8_t private_key[32], const uint8_t hash[32],
                     void *signature, size_t *signature_size) {
    if (!hash || !signature_size || (!signature && *signature_size))
        return -1;
    EC_KEY *key = fl_hks_p256_private(private_key);
    uint8_t buffer[80];
    unsigned len = 0;
    bool ok = key && ECDSA_size(key) <= sizeof buffer && ECDSA_sign(0, hash, 32, buffer, &len, key);
    EC_KEY_free(key);
    if (!ok)
        return -1;
    // DER length varies across signatures. Reserve the maximum on retry.
    if (*signature_size < len) {
        *signature_size = 72;
        return 1;
    }
    memcpy(signature, buffer, len);
    *signature_size = len;
    return 0;
}

int fl_hks_p256_verify(const void *public_key, size_t public_size, const uint8_t hash[32],
                       const void *signature, size_t signature_size) {
    EC_KEY *key = fl_hks_p256_peer(public_key, public_size);
    bool valid = key && hash && signature && signature_size && signature_size <= 72 &&
                 ECDSA_verify(0, hash, 32, signature, signature_size, key) == 1;
    EC_KEY_free(key);
    return valid;
}

void fl_hks_cbc_cleanup(struct fl_hks_cbc *ctx) {
    EVP_CIPHER_CTX_free(ctx->cipher);
    fl_hks_clear(ctx, sizeof *ctx);
}

int fl_hks_cbc_start(struct fl_hks_cbc *ctx, const void *key, size_t key_size,
                     uint32_t padding, bool encrypt, const uint8_t *iv, size_t iv_size) {
    if (!ctx || !key || (key_size != 16 && key_size != 24 && key_size != 32) ||
        !iv || iv_size != 16 ||
        (padding != 0 && padding != 5 && padding != 4))
        return -1;
    memset(ctx, 0, sizeof *ctx);
    ctx->encrypt = encrypt;
    ctx->padding = padding;
    const EVP_CIPHER *cipher = key_size == 16 ? EVP_aes_128_cbc() :
                               key_size == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
    ctx->cipher = EVP_CIPHER_CTX_new();
    if (!ctx->cipher || !EVP_CipherInit_ex(ctx->cipher, cipher, NULL, key, iv, encrypt) ||
        !EVP_CIPHER_CTX_set_padding(ctx->cipher, padding != 0)) {
        fl_hks_cbc_cleanup(ctx);
        return -1;
    }
    return 0;
}

size_t fl_hks_cbc_update_size(const struct fl_hks_cbc *ctx, size_t input_size) {
    size_t total = (size_t)ctx->pending_len + input_size;
    if (ctx->encrypt || ctx->padding == 0)
        return total & ~(size_t)15;
    if (total < 16)
        return 0;
    return (total - 16) & ~(size_t)15;
}

static int fl_hks_cbc_process(struct fl_hks_cbc *ctx, void *out, size_t *out_size,
                               const void *input, size_t input_size, bool finish) {
    if (!ctx || !ctx->cipher || (!input && input_size) || !out_size || input_size > INT_MAX - 64)
        return -1;
    size_t total = ctx->pending_len + input_size;
    size_t emit = fl_hks_cbc_update_size(ctx, input_size);
    if (finish) {
        if (ctx->encrypt && ctx->padding)
            emit = total + 16 - total % 16;
        else if (total % 16 || (ctx->padding && !total))
            return -2;
        else
            emit = total;
    }
    if (*out_size < emit || (emit && !out)) {
        *out_size = emit;
        return 1;
    }

    // EVP may write a full extra block while checking padding. Stage the
    // result until the exact HUKS output length and final status are known.
    size_t cap = total + 2 * EVP_MAX_BLOCK_LENGTH;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return -1;
    memcpy(buf, ctx->held, ctx->held_len);
    int n = 0, last = 0, rc = -1;
    if (input_size && !EVP_CipherUpdate(ctx->cipher, buf + ctx->held_len, &n, input, (int)input_size))
        goto done;
    size_t written = ctx->held_len + (size_t)n;
    if (finish) {
        if (!EVP_CipherFinal_ex(ctx->cipher, buf + written, &last)) {
            if (!ctx->encrypt && ctx->padding)
                rc = -3;
            goto done;
        }
        written += (size_t)last;
        if (written > emit)
            goto done;
        emit = written;
    }
    // Padded decryption in HUKS retains the last complete block even
    // when part of the next block has already arrived.
    if (written < emit || written - emit > sizeof ctx->held)
        goto done;
    ctx->held_len = written - emit;
    memcpy(ctx->held, buf + emit, ctx->held_len);
    ctx->pending_len = finish ? 0 : total - emit;
    if (emit)
        memcpy(out, buf, emit);
    *out_size = emit;
    rc = 0;
done:
    if (rc) {
        ERR_clear_error();
        if (emit)
            fl_hks_clear(out, emit);
        *out_size = 0;
    }
    fl_hks_clear(buf, cap);
    free(buf);
    return rc;
}

int fl_hks_cbc_update(struct fl_hks_cbc *ctx, void *out, size_t *out_size,
                      const void *input, size_t input_size) {
    return fl_hks_cbc_process(ctx, out, out_size, input, input_size, false);
}

int fl_hks_cbc_finish(struct fl_hks_cbc *ctx, void *out, size_t *out_size,
                      const void *input, size_t input_size) {
    return fl_hks_cbc_process(ctx, out, out_size, input, input_size, true);
}
