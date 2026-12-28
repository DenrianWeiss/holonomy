// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "provider.h"
#include "crypto/crypto.h"
#include <stdlib.h>
#include <string.h>

#define FL_HKS_TAG_ALGORITHM 0x20000001u
#define FL_HKS_TAG_PURPOSE 0x20000002u
#define FL_HKS_TAG_KEY_SIZE 0x20000003u
#define FL_HKS_TAG_DIGEST 0x20000004u
#define FL_HKS_TAG_PADDING 0x20000005u
#define FL_HKS_TAG_BLOCK_MODE 0x20000006u
#define FL_HKS_TAG_ASSOCIATED_DATA 0x50000008u
#define FL_HKS_TAG_NONCE 0x50000009u
#define FL_HKS_TAG_INFO 0x5000000bu
#define FL_HKS_TAG_SALT 0x5000000cu
#define FL_HKS_TAG_KEY_GENERATE_TYPE 0x2000000fu
#define FL_HKS_TAG_AGREE_ALG 0x20000013u
#define FL_HKS_TAG_DERIVE_KEY_SIZE 0x20000018u
#define FL_HKS_TAG_IMPORT_KEY_TYPE 0x20000019u
#define FL_HKS_TAG_UNWRAP_ALGORITHM_SUITE 0x2000001au
#define FL_HKS_TAG_DERIVED_AGREED_KEY_STORAGE_FLAG 0x2000001du
#define FL_HKS_TAG_NO_AUTH_REQUIRED 0x4000012fu
#define FL_HKS_TAG_USER_AUTH_TYPE 0x20000130u
#define FL_HKS_TAG_AUTH_TIMEOUT 0x20000131u
#define FL_HKS_TAG_AUTH_TOKEN 0x50000132u
#define FL_HKS_TAG_KEY_AUTH_ACCESS_TYPE 0x20000133u
#define FL_HKS_TAG_ATTESTATION_CHALLENGE 0x500001f5u
#define FL_HKS_TAG_ATTESTATION_ID_ALIAS 0x500001ffu
#define FL_HKS_TAG_IS_ALLOWED_WRAP 0x400003ebu
#define FL_HKS_TAG_AE_TAG 0x50002719u
#define FL_HKS_TAG_IV 0x5000000au
#define FL_HKS_TAG_RSA_PSS_SALT_LEN_TYPE 0x2000001eu

#define FL_HKS_ALG_RSA 1
#define FL_HKS_ALG_ECC 2
#define FL_HKS_ALG_AES 20
#define FL_HKS_ALG_HMAC 50
#define FL_HKS_ALG_HKDF 51
#define FL_HKS_ALG_ECDH 100
#define FL_HKS_PURPOSE_ENCRYPT 1
#define FL_HKS_PURPOSE_DECRYPT 2
#define FL_HKS_PURPOSE_SIGN 4
#define FL_HKS_PURPOSE_VERIFY 8
#define FL_HKS_PURPOSE_DERIVE 16
#define FL_HKS_PURPOSE_WRAP 32
#define FL_HKS_PURPOSE_UNWRAP 64
#define FL_HKS_PURPOSE_MAC 128
#define FL_HKS_PURPOSE_AGREE 256
#define FL_HKS_DIGEST_NONE 0
#define FL_HKS_DIGEST_SHA256 12
#define FL_HKS_PADDING_NONE 0
#define FL_HKS_PADDING_OAEP 1
#define FL_HKS_PADDING_PSS 2
#define FL_HKS_PADDING_PKCS1_V1_5 3
#define FL_HKS_PADDING_PKCS5 4
#define FL_HKS_PADDING_PKCS7 5
#define FL_HKS_MODE_ECB 1
#define FL_HKS_MODE_CBC 2
#define FL_HKS_MODE_GCM 32
#define FL_HKS_STORAGE_TEMP 0
#define FL_HKS_STORAGE_PERSISTENT 1
#define FL_HKS_STORAGE_ONLY_USED_IN_HUKS 2
#define FL_HKS_STORAGE_KEY_EXPORT_ALLOWED 3

#define FL_HKS_MAX_MATERIAL 2048
#define FL_HKS_MAX_RSA_BYTES 512
#define FL_HKS_MAX_ALIAS 64
#define FL_HKS_PLAIN_HEADER 177
#define FL_HKS_KEY_HEADER 40
#define FL_HKS_PARAM_HEADER (8 + 2 * 24)
#define FL_HKS_SEALED_MAX (FL_HKS_PARAM_HEADER + FL_HKS_KEY_HEADER + FL_HKS_PLAIN_HEADER + FL_HKS_MAX_MATERIAL)
#define FL_HKS_TAG_KEY_VERSION 0x20002717u
#define FL_HKS_TAG_KEY 0x50002716u
#define FL_HKS_WRAP_HEADER 36

struct fl_hks_key {
    uint32_t algorithm, purpose, key_size, digest, padding, mode, flags;
    bool auth_required, public_only, allow_wrap;
    uint32_t alias_size, material_size;
    uint8_t alias[FL_HKS_MAX_ALIAS];
    uint8_t public_key[65];
    uint8_t material[FL_HKS_MAX_MATERIAL];
};

struct fl_hks_operation {
    struct fl_hks_operation *next;
    uint64_t handle;
    uint32_t algorithm, purpose, digest;
    bool active, encrypt, public_only;
    uint8_t key[FL_HKS_MAX_MATERIAL];
    uint32_t key_size;
    uint32_t key_bits, material_size, padding, mode;
    uint8_t public_key[65];
    uint8_t tag[16];
    EVP_CIPHER_CTX *gcm;
    struct fl_hks_cbc cbc;
    uint8_t rsa_in[FL_HKS_MAX_RSA_BYTES];
    uint32_t rsa_in_len;
    SHA256_CTX hash;
    HMAC_CTX *hmac;
};

static inline TEEC_Result fl_hks_output(TEEC_TempMemoryReference *out, const void *data, size_t size) {
    if (!out || size > UINT32_MAX || (out->size && !out->buffer))
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t capacity = out->size;
    out->size = (uint32_t)size;
    if (capacity < size)
        return TEEC_ERROR_SHORT_BUFFER;
    if (size)
        memmove(out->buffer, data, size);
    return TEEC_SUCCESS;
}

bool fl_hks_rsa_bits_valid(uint32_t bits);
int fl_hks_rsa_material_check(const uint8_t *material, size_t material_size,
                              uint32_t key_size, bool public_only);
TEEC_Result fl_hks_rsa_import_material(const struct fl_hks_blob *input, uint32_t key_size,
                                      uint32_t import_type, uint8_t *material,
                                      size_t *material_size);
TEEC_Result fl_hks_rsa_export_public(const struct fl_hks_key *key, TEEC_TempMemoryReference *out);
TEEC_Result fl_hks_rsa_crypt(const struct fl_hks_key *key,
                             const struct fl_hks_blob *input, TEEC_TempMemoryReference *out,
                             bool encrypt);
TEEC_Result fl_hks_rsa_sign_verify_data(const struct fl_hks_key *key,
                                        const struct fl_hks_paramset *params,
                                        const struct fl_hks_blob *data,
                                        const struct fl_hks_blob *signature,
                                        TEEC_TempMemoryReference *out, bool sign);
