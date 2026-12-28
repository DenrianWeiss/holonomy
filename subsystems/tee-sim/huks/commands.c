// SPDX-License-Identifier: GPL-2.0-only
#include "software.h"
#include <huks.h>

#define FL_HKS_TAG_ASYMMETRIC_PUBLIC_KEY_DATA 0x50004e22u
#define FL_HKS_TAG_ASYMMETRIC_PRIVATE_KEY_DATA 0x50004e23u

static TEEC_Result fl_hks_decode(const struct fl_hks_blob *blob, struct fl_hks_paramset *set) {
    return fl_hks_paramset_decode(blob->data, blob->size, true, 0, set);
}

static TEEC_Result fl_hks_wrapper(TEEC_Operation *op, struct fl_hks_paramset *set,
                                  struct fl_hks_blob *blobs, unsigned count) {
    struct fl_hks_blob input = {(uint32_t)op->params[0].tmpref.size, op->params[0].tmpref.buffer};
    TEEC_Result rc = fl_hks_decode(&input, set);
    if (rc)
        return rc;
    for (unsigned i = 0; i < count; ++i) {
        rc = fl_hks_wrapped_get(set, i, blobs + i, NULL);
        if (rc) {
            fl_hks_paramset_clear(set);
            return rc;
        }
    }
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_opt_u32(const struct fl_hks_paramset *set, uint32_t tag,
                                  uint32_t *value, bool *present) {
    const struct fl_hks_param *param;
    TEEC_Result rc = fl_hks_find_unique(set, tag, &param);
    if (rc)
        return rc;
    if (present)
        *present = param != NULL;
    if (!param)
        return TEEC_SUCCESS;
    if (fl_hks_tag_type(param->tag) != 2)
        return TEEC_ERROR_BAD_PARAMETERS;
    *value = param->uint32_param;
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_get_u32(const struct fl_hks_paramset *set, uint32_t tag,
                                  uint32_t *value, bool required) {
    bool present = false;
    TEEC_Result rc = fl_hks_opt_u32(set, tag, value, &present);
    if (rc)
        return rc;
    return required && !present ? TEEC_ERROR_BAD_PARAMETERS : TEEC_SUCCESS;
}

static TEEC_Result fl_hks_get_bool(const struct fl_hks_paramset *set, uint32_t tag,
                                   bool *value) {
    const struct fl_hks_param *param;
    TEEC_Result rc = fl_hks_find_unique(set, tag, &param);
    if (rc)
        return rc;
    if (param) {
        if (fl_hks_tag_type(param->tag) != 4)
            return TEEC_ERROR_BAD_PARAMETERS;
        *value = param->bool_param;
    }
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_get_bytes(const struct fl_hks_paramset *set, uint32_t tag,
                                    const struct fl_hks_blob **blob) {
    const struct fl_hks_param *param;
    TEEC_Result rc = fl_hks_find_unique(set, tag, &param);
    if (rc)
        return rc;
    if (!param) {
        *blob = NULL;
        return TEEC_SUCCESS;
    }
    if (fl_hks_tag_type(param->tag) != 5 || (param->blob.size && !param->blob.data))
        return TEEC_ERROR_BAD_PARAMETERS;
    *blob = &param->blob;
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_read_policy(const struct fl_hks_paramset *params,
                                      const struct fl_hks_blob *alias,
                                      struct fl_hks_key *key) {
    memset(key, 0, sizeof *key);
    if (!alias || !alias->size || alias->size > FL_HKS_MAX_ALIAS || !alias->data)
        return TEEC_ERROR_BAD_PARAMETERS;
    key->alias_size = alias->size;
    memcpy(key->alias, alias->data, alias->size);
    TEEC_Result rc = fl_hks_get_u32(params, FL_HKS_TAG_ALGORITHM, &key->algorithm, true);
    if (rc)
        return rc;
    if (key->algorithm == FL_HKS_ALG_ECDH)
        key->algorithm = FL_HKS_ALG_ECC;
    rc = fl_hks_get_u32(params, FL_HKS_TAG_PURPOSE, &key->purpose, true);
    if (rc || !key->purpose || (key->purpose & ~0x1ffu))
        return rc ? rc : TEEC_ERROR_BAD_PARAMETERS;
    rc = fl_hks_get_u32(params, FL_HKS_TAG_KEY_SIZE, &key->key_size, true);
    if (rc)
        return rc;
    uint32_t default_digest = key->algorithm == FL_HKS_ALG_AES ? FL_HKS_DIGEST_NONE : FL_HKS_DIGEST_SHA256;
    key->digest = default_digest;
    rc = fl_hks_get_u32(params, FL_HKS_TAG_DIGEST, &key->digest, false);
    if (rc || (key->digest != FL_HKS_DIGEST_NONE && key->digest != FL_HKS_DIGEST_SHA256))
        return rc ? rc : TEEC_ERROR_NOT_SUPPORTED;
    key->padding = FL_HKS_PADDING_NONE;
    key->mode = key->algorithm == FL_HKS_ALG_AES ? FL_HKS_MODE_GCM : 0;
    rc = fl_hks_get_u32(params, FL_HKS_TAG_PADDING, &key->padding, false);
    if (!rc)
        rc = fl_hks_get_u32(params, FL_HKS_TAG_BLOCK_MODE, &key->mode, false);
    if (rc)
        return rc;
    bool no_auth = true;
    rc = fl_hks_get_bool(params, FL_HKS_TAG_NO_AUTH_REQUIRED, &no_auth);
    if (!rc)
        rc = fl_hks_get_bool(params, FL_HKS_TAG_IS_ALLOWED_WRAP, &key->allow_wrap);
    if (rc)
        return rc;
    key->auth_required = !no_auth;
    key->flags = key->allow_wrap ? 1 : 0;
    if (key->algorithm == FL_HKS_ALG_ECC) {
        if (key->key_size != 256 || key->digest != FL_HKS_DIGEST_SHA256 ||
            key->mode != 0 || key->padding != 0 ||
            (key->purpose & ~(FL_HKS_PURPOSE_SIGN | FL_HKS_PURPOSE_VERIFY |
                              FL_HKS_PURPOSE_AGREE | FL_HKS_PURPOSE_UNWRAP)) ||
            !(key->purpose & (FL_HKS_PURPOSE_SIGN | FL_HKS_PURPOSE_VERIFY |
                              FL_HKS_PURPOSE_AGREE | FL_HKS_PURPOSE_UNWRAP)))
            return TEEC_ERROR_NOT_SUPPORTED;
    } else if (key->algorithm == FL_HKS_ALG_RSA) {
        uint32_t purpose = key->purpose;
        if (!fl_hks_rsa_bits_valid(key->key_size) ||
            (key->mode != 0 && key->mode != FL_HKS_MODE_ECB) ||
            (key->padding != FL_HKS_PADDING_NONE && key->padding != FL_HKS_PADDING_OAEP &&
             key->padding != FL_HKS_PADDING_PSS && key->padding != FL_HKS_PADDING_PKCS1_V1_5) ||
            (purpose & ~(FL_HKS_PURPOSE_ENCRYPT | FL_HKS_PURPOSE_DECRYPT |
                         FL_HKS_PURPOSE_SIGN | FL_HKS_PURPOSE_VERIFY)) ||
            ((purpose & (FL_HKS_PURPOSE_ENCRYPT | FL_HKS_PURPOSE_DECRYPT)) &&
             key->padding == FL_HKS_PADDING_PSS) ||
            ((purpose & (FL_HKS_PURPOSE_SIGN | FL_HKS_PURPOSE_VERIFY)) &&
             (key->padding == FL_HKS_PADDING_NONE || key->padding == FL_HKS_PADDING_OAEP ||
              key->digest != FL_HKS_DIGEST_SHA256)) ||
            (key->padding == FL_HKS_PADDING_OAEP && key->digest != FL_HKS_DIGEST_SHA256))
            return TEEC_ERROR_NOT_SUPPORTED;
    } else if (key->algorithm == FL_HKS_ALG_AES) {
        bool mode_ok = (key->mode == FL_HKS_MODE_GCM && key->padding == FL_HKS_PADDING_NONE) ||
                       (key->mode == FL_HKS_MODE_CBC &&
                        (key->padding == FL_HKS_PADDING_NONE ||
                         key->padding == FL_HKS_PADDING_PKCS7 ||
                         key->padding == FL_HKS_PADDING_PKCS5));
        if ((key->key_size != 128 && key->key_size != 192 && key->key_size != 256) ||
            // storage_daemon supplies SHA256 as a policy attribute. The
            // common digest whitelist above and usage checks still apply.
            !mode_ok ||
            (key->purpose & ~(FL_HKS_PURPOSE_ENCRYPT | FL_HKS_PURPOSE_DECRYPT |
                              FL_HKS_PURPOSE_DERIVE | FL_HKS_PURPOSE_WRAP |
                              FL_HKS_PURPOSE_UNWRAP)) ||
            !(key->purpose & (FL_HKS_PURPOSE_ENCRYPT | FL_HKS_PURPOSE_DECRYPT |
                              FL_HKS_PURPOSE_DERIVE | FL_HKS_PURPOSE_WRAP |
                              FL_HKS_PURPOSE_UNWRAP)))
            return TEEC_ERROR_NOT_SUPPORTED;
    } else if (key->algorithm == FL_HKS_ALG_HMAC) {
        if (key->key_size < 128 || key->key_size > FL_HKS_MAX_MATERIAL * 8 ||
            (key->key_size & 7) || key->digest != FL_HKS_DIGEST_SHA256 ||
            key->mode != 0 || key->padding != 0 ||
            (key->purpose & ~(FL_HKS_PURPOSE_MAC | FL_HKS_PURPOSE_DERIVE)) ||
            !(key->purpose & (FL_HKS_PURPOSE_MAC | FL_HKS_PURPOSE_DERIVE)))
            return TEEC_ERROR_NOT_SUPPORTED;
    } else if (key->algorithm == FL_HKS_ALG_HKDF) {
        if (key->key_size < 128 || key->key_size > FL_HKS_MAX_MATERIAL * 8 ||
            (key->key_size & 7) || key->digest != FL_HKS_DIGEST_SHA256 ||
            key->mode != 0 || key->padding != 0 ||
            key->purpose != FL_HKS_PURPOSE_DERIVE)
            return TEEC_ERROR_NOT_SUPPORTED;
    } else {
        return TEEC_ERROR_NOT_SUPPORTED;
    }
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_generate(const struct fl_hks_blob *alias,
                                   const struct fl_hks_paramset *params,
                                   TEEC_TempMemoryReference *out) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_read_policy(params, alias, &key);
    if (rc)
        return rc;
    if (key.algorithm == FL_HKS_ALG_RSA) {
        size_t material_size = 0;
        if (iz_rsa_generate(key.key_size, key.material, sizeof key.material, &material_size) ||
            material_size > sizeof key.material ||
            fl_hks_rsa_material_check(key.material, material_size, key.key_size, false))
            rc = TEEC_ERROR_SECURITY;
        if (!rc)
            key.material_size = (uint32_t)material_size;
    } else {
        key.material_size = key.algorithm == FL_HKS_ALG_ECC ? 32 : key.key_size / 8;
        if (key.algorithm == FL_HKS_ALG_ECC) {
            if (fl_hks_p256_generate_provider(key.material, key.public_key))
                rc = TEEC_ERROR_SECURITY;
        } else if (fl_hks_provider_random(key.material, key.material_size)) {
            rc = TEEC_ERROR_SECURITY;
        }
    }
    if (!rc)
        rc = fl_hks_seal(&key, out);
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_import_ecc(const struct fl_hks_blob *material,
                                     const struct fl_hks_paramset *params,
                                     struct fl_hks_key *key) {
    uint32_t type = 0;
    TEEC_Result rc = fl_hks_get_u32(params, FL_HKS_TAG_IMPORT_KEY_TYPE, &type, false);
    if (rc || type > 2)
        return rc ? rc : TEEC_ERROR_BAD_PARAMETERS;
    key->public_only = type == 0;
    if (material->size == 65 && material->data && material->data[0] == 4) {
        if (type != 0)
            return TEEC_ERROR_BAD_PARAMETERS;
        memcpy(key->public_key, material->data, 65);
        uint8_t scalar[32] = {0}, shared[32];
        scalar[31] = 1;
        rc = fl_hks_p256_ecdh(scalar, key->public_key, 65, shared) ?
             TEEC_ERROR_BAD_PARAMETERS : TEEC_SUCCESS;
        fl_hks_clear(shared, sizeof shared);
        return rc;
    }
    if (material->size < 20 || !material->data)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t algorithm = fl_hks_read32(material->data);
    uint32_t bits = fl_hks_read32(material->data + 4);
    uint32_t sizes[3] = {fl_hks_read32(material->data + 8), fl_hks_read32(material->data + 12),
                         fl_hks_read32(material->data + 16)};
    size_t total = 20;
    for (unsigned i = 0; i < 3; ++i) {
        if ((sizes[i] != 0 && sizes[i] != 32) || sizes[i] > material->size - total)
            return TEEC_ERROR_BAD_PARAMETERS;
        total += sizes[i];
    }
    if (total != material->size || (algorithm != FL_HKS_ALG_ECC && algorithm != FL_HKS_ALG_ECDH) ||
        bits != 256 || ((sizes[0] == 0) != (sizes[1] == 0)))
        return TEEC_ERROR_BAD_PARAMETERS;
    const uint8_t *x = material->data + 20;
    const uint8_t *y = x + sizes[0];
    const uint8_t *z = y + sizes[1];
    if (type == 0 && sizes[2])
        return TEEC_ERROR_BAD_PARAMETERS;
    if (type == 1 && !sizes[2])
        return TEEC_ERROR_BAD_PARAMETERS;
    if (type == 2 && (!sizes[0] || !sizes[2]))
        return TEEC_ERROR_BAD_PARAMETERS;
    if (sizes[0]) {
        key->public_key[0] = 4;
        memcpy(key->public_key + 1, x, 32);
        memcpy(key->public_key + 33, y, 32);
    }
    if (sizes[2]) {
        key->material_size = 32;
        memcpy(key->material, z, 32);
        uint8_t public_key[65];
        if (fl_hks_p256_public(key->material, public_key))
            return TEEC_ERROR_BAD_PARAMETERS;
        if (sizes[0] && memcmp(public_key, key->public_key, 65))
            return TEEC_ERROR_BAD_PARAMETERS;
        if (!sizes[0])
            memcpy(key->public_key, public_key, 65);
    }
    if (!sizes[2]) {
        uint8_t scalar[32] = {0}, shared[32];
        scalar[31] = 1;
        rc = fl_hks_p256_ecdh(scalar, key->public_key, 65, shared) ?
             TEEC_ERROR_BAD_PARAMETERS : TEEC_SUCCESS;
        fl_hks_clear(shared, sizeof shared);
    }
    return rc;
}

static TEEC_Result fl_hks_import(const struct fl_hks_blob *alias,
                                 const struct fl_hks_blob *material,
                                 const struct fl_hks_paramset *params,
                                 TEEC_TempMemoryReference *out) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_read_policy(params, alias, &key);
    if (rc || !material || !material->size || !material->data) {
        fl_hks_clear(&key, sizeof key);
        return rc ? rc : TEEC_ERROR_BAD_PARAMETERS;
    }
    if (key.algorithm == FL_HKS_ALG_RSA) {
        uint32_t type = 0;
        rc = fl_hks_get_u32(params, FL_HKS_TAG_IMPORT_KEY_TYPE, &type, false);
        if (rc || type > 2) {
            fl_hks_clear(&key, sizeof key);
            return rc ? rc : TEEC_ERROR_BAD_PARAMETERS;
        }
        size_t material_size = 0;
        rc = fl_hks_rsa_import_material(material, key.key_size, type, key.material, &material_size);
        if (!rc) {
            key.material_size = (uint32_t)material_size;
            key.public_only = type == 0;
        }
    } else if (key.algorithm == FL_HKS_ALG_ECC) {
        rc = fl_hks_import_ecc(material, params, &key);
    } else {
        if (material->size != key.key_size / 8 || material->size > sizeof key.material)
            rc = TEEC_ERROR_BAD_PARAMETERS;
        else {
            key.material_size = material->size;
            memcpy(key.material, material->data, material->size);
        }
    }
    if (!rc)
        rc = fl_hks_seal(&key, out);
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static bool fl_hks_algorithm_matches(const struct fl_hks_key *key,
                                     uint32_t operation, uint32_t algorithm) {
    if (algorithm == key->algorithm)
        return true;
    if (operation == FL_HKS_PURPOSE_AGREE && algorithm == FL_HKS_ALG_ECDH &&
        key->algorithm == FL_HKS_ALG_ECC)
        return true;
    if (operation == FL_HKS_PURPOSE_DERIVE && algorithm == FL_HKS_ALG_HKDF &&
        (key->algorithm == FL_HKS_ALG_AES || key->algorithm == FL_HKS_ALG_HMAC ||
         key->algorithm == FL_HKS_ALG_HKDF))
        return true;
    return false;
}

static TEEC_Result fl_hks_use_key(const struct fl_hks_blob *blob,
                                  const struct fl_hks_paramset *params,
                                  uint32_t operation, struct fl_hks_key *key) {
    TEEC_Result rc = fl_hks_open(blob, key);
    if (rc)
        return rc;
    uint32_t algorithm = key->algorithm, purpose = operation, value;
    bool present = false;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_ALGORITHM, &algorithm, &present);
    if (rc)
        goto fail;
    if (!present)
        algorithm = key->algorithm;
    if (!fl_hks_algorithm_matches(key, operation, algorithm)) {
        rc = TEEC_ERROR_ACCESS_DENIED;
        goto fail;
    }
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_PURPOSE, &purpose, &present);
    if (rc)
        goto fail;
    if (present && purpose != operation) {
        rc = TEEC_ERROR_ACCESS_DENIED;
        goto fail;
    }
    if (!operation || !(key->purpose & operation)) {
        rc = TEEC_ERROR_ACCESS_DENIED;
        goto fail;
    }
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_KEY_SIZE, &value, &present);
    if (rc)
        goto fail;
    if (present && value != key->key_size) {
        rc = TEEC_ERROR_ACCESS_DENIED;
        goto fail;
    }
    value = key->digest;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_DIGEST, &value, &present);
    if (rc)
        goto fail;
    if (present && value != key->digest) {
        rc = TEEC_ERROR_ACCESS_DENIED;
        goto fail;
    }
    if (key->algorithm == FL_HKS_ALG_AES || key->algorithm == FL_HKS_ALG_RSA) {
        value = key->mode;
        rc = fl_hks_opt_u32(params, FL_HKS_TAG_BLOCK_MODE, &value, &present);
        if (rc)
            goto fail;
        if (present && value != key->mode) {
            rc = TEEC_ERROR_ACCESS_DENIED;
            goto fail;
        }
        value = key->padding;
        rc = fl_hks_opt_u32(params, FL_HKS_TAG_PADDING, &value, &present);
        if (rc)
            goto fail;
        if (present && value != key->padding) {
            rc = TEEC_ERROR_ACCESS_DENIED;
            goto fail;
        }
    }
    if (key->auth_required) {
        const struct fl_huks_provider *provider = fl_hks_provider();
        if (!provider->authorize) {
            rc = TEEC_ERROR_ACCESS_DENIED;
            goto fail;
        }
        rc = provider->authorize(provider->ctx, operation, NULL, params);
        if (rc)
            goto fail;
    }
    return TEEC_SUCCESS;
fail:
    fl_hks_clear(key, sizeof *key);
    return rc;
}

static TEEC_Result fl_hks_validate_key_query(const struct fl_hks_key *key,
                                             const struct fl_hks_paramset *params) {
    uint32_t value;
    bool present;
    TEEC_Result rc = fl_hks_opt_u32(params, FL_HKS_TAG_ALGORITHM, &value, &present);
    if (rc)
        return rc;
    if (present && value != key->algorithm &&
        !(value == FL_HKS_ALG_ECDH && key->algorithm == FL_HKS_ALG_ECC))
        return TEEC_ERROR_ACCESS_DENIED;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_PURPOSE, &value, &present);
    if (rc)
        return rc;
    if (present && value != key->purpose)
        return TEEC_ERROR_ACCESS_DENIED;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_KEY_SIZE, &value, &present);
    if (rc)
        return rc;
    if (present && value != key->key_size)
        return TEEC_ERROR_ACCESS_DENIED;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_DIGEST, &value, &present);
    if (rc)
        return rc;
    if (present && value != key->digest)
        return TEEC_ERROR_ACCESS_DENIED;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_BLOCK_MODE, &value, &present);
    if (rc)
        return rc;
    if (present && value != key->mode)
        return TEEC_ERROR_ACCESS_DENIED;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_PADDING, &value, &present);
    if (rc)
        return rc;
    if (present && value != key->padding)
        return TEEC_ERROR_ACCESS_DENIED;
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_sign_verify(const struct fl_hks_blob *key_blob,
                                      const struct fl_hks_paramset *params,
                                      const struct fl_hks_blob *data,
                                      const struct fl_hks_blob *signature,
                                      TEEC_TempMemoryReference *out, bool sign) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_use_key(key_blob, params,
                                    sign ? FL_HKS_PURPOSE_SIGN : FL_HKS_PURPOSE_VERIFY, &key);
    if (rc)
        return rc;
    if (key.algorithm == FL_HKS_ALG_RSA) {
        rc = fl_hks_rsa_sign_verify_data(&key, params, data, signature, out, sign);
        goto done;
    }
    if (key.algorithm != FL_HKS_ALG_ECC || key.digest != FL_HKS_DIGEST_SHA256 ||
        (sign && key.public_only)) {
        rc = TEEC_ERROR_NOT_SUPPORTED;
        goto done;
    }
    if ((!data || (data->size && !data->data))) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto done;
    }
    uint8_t hash[32];
    fl_hks_sha256(data->data, data->size, hash);
    if (sign) {
        uint8_t buffer[80];
        size_t size = sizeof buffer;
        if (fl_hks_p256_sign(key.material, hash, buffer, &size))
            rc = TEEC_ERROR_SECURITY;
        else
            rc = fl_hks_output(out, buffer, size);
        fl_hks_clear(buffer, sizeof buffer);
    } else {
        if (!signature || !signature->size || !signature->data ||
            !fl_hks_p256_verify(key.public_key, sizeof key.public_key, hash,
                                signature->data, signature->size))
            rc = TEEC_ERROR_SECURITY;
    }
    fl_hks_clear(hash, sizeof hash);
done:
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_cbc_iv_param(const struct fl_hks_paramset *params,
                                       const struct fl_hks_blob **iv) {
    const struct fl_hks_blob *by_iv = NULL, *by_nonce = NULL;
    TEEC_Result rc = fl_hks_get_bytes(params, FL_HKS_TAG_IV, &by_iv);
    if (!rc)
        rc = fl_hks_get_bytes(params, FL_HKS_TAG_NONCE, &by_nonce);
    if (rc)
        return rc;
    if (by_iv && by_nonce &&
        (by_iv->size != by_nonce->size ||
         (by_iv->size && memcmp(by_iv->data, by_nonce->data, by_iv->size))))
        return TEEC_ERROR_BAD_PARAMETERS;
    *iv = by_iv ? by_iv : by_nonce;
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_cbc_cipher(const struct fl_hks_key *key,
                                     const struct fl_hks_paramset *params,
                                     const struct fl_hks_blob *input,
                                     TEEC_TempMemoryReference *out, bool encrypt) {
    if (key->padding != FL_HKS_PADDING_NONE && key->padding != FL_HKS_PADDING_PKCS7 &&
        key->padding != FL_HKS_PADDING_PKCS5)
        return TEEC_ERROR_NOT_SUPPORTED;
    if (!input || (input->size && !input->data) || !out)
        return TEEC_ERROR_BAD_PARAMETERS;
    const struct fl_hks_blob *iv = NULL, *tag = NULL, *aad = NULL;
    TEEC_Result rc = fl_hks_cbc_iv_param(params, &iv);
    if (!rc)
        rc = fl_hks_get_bytes(params, FL_HKS_TAG_AE_TAG, &tag);
    if (!rc)
        rc = fl_hks_get_bytes(params, FL_HKS_TAG_ASSOCIATED_DATA, &aad);
    if (rc)
        return rc;
    if (!iv || !iv->data || iv->size != 16 || tag || (aad && aad->size))
        return TEEC_ERROR_BAD_PARAMETERS;

    size_t cap = (size_t)input->size + 32;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return TEEC_ERROR_OUT_OF_MEMORY;
    struct fl_hks_cbc cbc = {0};
    TEEC_Result result;
    size_t ulen = cap;
    int crc = fl_hks_cbc_start(&cbc, key->material, key->material_size, key->padding,
                               encrypt, iv->data, iv->size) ? -1 : 0;
    if (!crc)
        crc = fl_hks_cbc_update(&cbc, buf, &ulen, input->data, input->size);
    if (!crc) {
        size_t fcap = cap - ulen;
        int frc = fl_hks_cbc_finish(&cbc, buf + ulen, &fcap, NULL, 0);
        if (!frc) {
            result = fl_hks_output(out, buf, ulen + fcap);
        } else {
            if (out && frc == 1)
                out->size = (uint32_t)fcap;
            result = frc == 1 ? TEEC_ERROR_SHORT_BUFFER :
                     frc == -3 ? TEEC_ERROR_SECURITY : TEEC_ERROR_BAD_PARAMETERS;
        }
    } else {
        if (out && crc == 1 && ulen <= UINT32_MAX)
            out->size = (uint32_t)ulen;
        result = crc == 1 ? TEEC_ERROR_SHORT_BUFFER :
                 crc == -3 ? TEEC_ERROR_SECURITY : TEEC_ERROR_BAD_PARAMETERS;
    }
    fl_hks_cbc_cleanup(&cbc);
    fl_hks_clear(buf, cap);
    free(buf);
    return result;
}

static TEEC_Result fl_hks_cipher(const struct fl_hks_blob *key_blob,
                                 const struct fl_hks_paramset *params,
                                 const struct fl_hks_blob *input,
                                 TEEC_TempMemoryReference *out, bool encrypt) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_use_key(key_blob, params,
                                    encrypt ? FL_HKS_PURPOSE_ENCRYPT : FL_HKS_PURPOSE_DECRYPT, &key);
    if (rc)
        return rc;
    if (key.algorithm == FL_HKS_ALG_RSA) {
        rc = fl_hks_rsa_crypt(&key, input, out, encrypt);
        goto done;
    }
    if (key.algorithm == FL_HKS_ALG_AES && key.mode == FL_HKS_MODE_CBC) {
        rc = fl_hks_cbc_cipher(&key, params, input, out, encrypt);
        goto done;
    }
    if (key.algorithm != FL_HKS_ALG_AES || key.mode != FL_HKS_MODE_GCM) {
        rc = TEEC_ERROR_NOT_SUPPORTED;
        goto done;
    }
    const struct fl_hks_blob *nonce = NULL, *aad = NULL, *tag = NULL;
    rc = fl_hks_get_bytes(params, FL_HKS_TAG_AE_TAG, &tag);
    if (!rc && tag && (encrypt || tag->size != 16))
        rc = TEEC_ERROR_BAD_PARAMETERS;
    if (!rc)
        rc = fl_hks_get_bytes(params, FL_HKS_TAG_NONCE, &nonce);
    if (!rc)
        rc = fl_hks_get_bytes(params, FL_HKS_TAG_ASSOCIATED_DATA, &aad);
    if (rc) {
        goto done;
    }
    if (!nonce || !nonce->data || !fl_hks_nonce_valid(nonce->size)) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto done;
    }
    if (!input || (input->size && !input->data) || !out) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto done;
    }
    size_t input_size = input->size;
    if (!encrypt && !tag) {
        if (input_size < 16) {
            rc = TEEC_ERROR_BAD_PARAMETERS;
            goto done;
        }
        input_size -= 16;
    }
    size_t needed = input_size + (encrypt ? 16 : 0);
    if (out->size < needed) {
        out->size = (uint32_t)needed;
        rc = TEEC_ERROR_SHORT_BUFFER;
        goto done;
    }
    if (needed && !out->buffer) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto done;
    }
    uint8_t *buffer = malloc(needed ? needed : 1);
    if (!buffer) {
        rc = TEEC_ERROR_OUT_OF_MEMORY;
        goto done;
    }
    if (input_size)
        memcpy(buffer, input->data, input_size);
    static const uint8_t empty;
    const void *aad_data = aad ? aad->data : &empty;
    size_t aad_size = aad ? aad->size : 0;
    if (encrypt) {
        if (fl_hks_gcm_encrypt(key.material, key.material_size, nonce->data, nonce->size,
                               aad_data, aad_size, buffer, input_size, buffer + input_size))
            rc = TEEC_ERROR_SECURITY;
    } else if (fl_hks_gcm_decrypt(key.material, key.material_size, nonce->data, nonce->size,
                                  aad_data, aad_size, buffer, input_size,
                                  tag ? tag->data : input->data + input_size)) {
        rc = TEEC_ERROR_SECURITY;
    }
    if (!rc)
        rc = fl_hks_output(out, buffer, needed);
    fl_hks_clear(buffer, needed);
    free(buffer);
done:
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_mac(const struct fl_hks_blob *key_blob,
                              const struct fl_hks_paramset *params,
                              const struct fl_hks_blob *data,
                              TEEC_TempMemoryReference *out) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_use_key(key_blob, params, FL_HKS_PURPOSE_MAC, &key);
    if (rc)
        return rc;
    if (key.algorithm != FL_HKS_ALG_HMAC || key.digest != FL_HKS_DIGEST_SHA256) {
        rc = TEEC_ERROR_NOT_SUPPORTED;
    } else if (!data || (data->size && !data->data) || !out) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
    } else {
        uint8_t mac[32];
        fl_hks_hmac_sha256(key.material, key.material_size, data->data, data->size, mac);
        rc = fl_hks_output(out, mac, sizeof mac);
        fl_hks_clear(mac, sizeof mac);
    }
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_public_from_blob(const struct fl_hks_blob *blob, uint8_t public_key[65]) {
    if (!blob || !blob->data || !blob->size)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (blob->size == 65 && blob->data[0] == 4) {
        memcpy(public_key, blob->data, 65);
        uint8_t scalar[32] = {0}, shared[32];
        scalar[31] = 1;
        int bad = fl_hks_p256_ecdh(scalar, public_key, 65, shared);
        fl_hks_clear(shared, sizeof shared);
        return bad ? TEEC_ERROR_BAD_PARAMETERS : TEEC_SUCCESS;
    }
    if (fl_hks_key_file(blob)) {
        struct fl_hks_key key;
        TEEC_Result rc = fl_hks_open(blob, &key);
        if (!rc && key.algorithm == FL_HKS_ALG_ECC)
            memcpy(public_key, key.public_key, 65);
        else if (!rc)
            rc = TEEC_ERROR_BAD_PARAMETERS;
        fl_hks_clear(&key, sizeof key);
        return rc;
    }
    struct fl_hks_param import_type = {.tag = FL_HKS_TAG_IMPORT_KEY_TYPE, .uint32_param = 0};
    struct fl_hks_param import_params[1] = {import_type};
    struct fl_hks_paramset set = {.count = 1, .params = import_params};
    struct fl_hks_key key = {.algorithm = FL_HKS_ALG_ECC, .key_size = 256};
    TEEC_Result rc = fl_hks_import_ecc(blob, &set, &key);
    if (!rc)
        memcpy(public_key, key.public_key, 65);
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_agree(const struct fl_hks_paramset *params,
                                const struct fl_hks_blob *private_blob,
                                const struct fl_hks_blob *peer_blob,
                                TEEC_TempMemoryReference *out) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_use_key(private_blob, params, FL_HKS_PURPOSE_AGREE, &key);
    if (rc)
        return rc;
    uint32_t agree_alg = FL_HKS_ALG_ECDH;
    rc = fl_hks_get_u32(params, FL_HKS_TAG_AGREE_ALG, &agree_alg, false);
    if (!rc && agree_alg != FL_HKS_ALG_ECDH)
        rc = TEEC_ERROR_NOT_SUPPORTED;
    uint8_t peer[65], shared[32];
    if (!rc && (key.algorithm != FL_HKS_ALG_ECC || key.public_only))
        rc = TEEC_ERROR_NOT_SUPPORTED;
    if (!rc)
        rc = fl_hks_public_from_blob(peer_blob, peer);
    if (!rc && fl_hks_p256_ecdh(key.material, peer, sizeof peer, shared))
        rc = TEEC_ERROR_SECURITY;
    if (!rc)
        rc = fl_hks_output(out, shared, sizeof shared);
    fl_hks_clear(peer, sizeof peer);
    fl_hks_clear(shared, sizeof shared);
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_derive(const struct fl_hks_paramset *params,
                                 const struct fl_hks_blob *key_blob,
                                 TEEC_TempMemoryReference *out) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_use_key(key_blob, params, FL_HKS_PURPOSE_DERIVE, &key);
    if (rc)
        return rc;
    uint32_t output_size = 0;
    rc = fl_hks_get_u32(params, FL_HKS_TAG_DERIVE_KEY_SIZE, &output_size, true);
    if (!rc && (!output_size || output_size > 255 * 32))
        rc = TEEC_ERROR_BAD_PARAMETERS;
    const struct fl_hks_blob *salt = NULL, *info = NULL;
    if (!rc)
        rc = fl_hks_get_bytes(params, FL_HKS_TAG_SALT, &salt);
    if (!rc)
        rc = fl_hks_get_bytes(params, FL_HKS_TAG_INFO, &info);
    if (!rc && !out)
        rc = TEEC_ERROR_BAD_PARAMETERS;
    uint8_t *derived = NULL;
    if (!rc) {
        derived = malloc(output_size);
        if (!derived)
            rc = TEEC_ERROR_OUT_OF_MEMORY;
    }
    if (!rc && fl_hks_hkdf_sha256(salt ? salt->data : NULL, salt ? salt->size : 0,
                                  key.material, key.material_size,
                                  info ? info->data : NULL, info ? info->size : 0,
                                  derived, output_size))
        rc = TEEC_ERROR_SECURITY;
    if (!rc)
        rc = fl_hks_output(out, derived, output_size);
    if (derived)
        fl_hks_clear(derived, output_size);
    free(derived);
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_lv(const struct fl_hks_blob *input, size_t *offset,
                             struct fl_hks_blob *part) {
    if (*offset > input->size || input->size - *offset < 4)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t size = fl_hks_read32(input->data + *offset);
    *offset += 4;
    if (size > input->size - *offset)
        return TEEC_ERROR_BAD_PARAMETERS;
    part->size = size;
    part->data = input->data + *offset;
    *offset += size;
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_import_wrapped(const struct fl_hks_blob blobs[4],
                                         const struct fl_hks_paramset *params,
                                         TEEC_TempMemoryReference *out) {
    uint32_t suite = 0;
    TEEC_Result rc = fl_hks_get_u32(params, FL_HKS_TAG_UNWRAP_ALGORITHM_SUITE, &suite, true);
    if (rc)
        return rc;
    if (suite != 2)
        return TEEC_ERROR_NOT_SUPPORTED;
    struct fl_hks_key wrapping = {0};
    rc = fl_hks_open(&blobs[1], &wrapping);
    if (rc)
        return rc;
    if (wrapping.algorithm != FL_HKS_ALG_ECC || wrapping.public_only ||
        !(wrapping.purpose & FL_HKS_PURPOSE_UNWRAP) || !wrapping.material_size) {
        rc = TEEC_ERROR_ACCESS_DENIED;
        goto done;
    }
    if (wrapping.auth_required) {
        const struct fl_huks_provider *provider = fl_hks_provider();
        if (!provider->authorize) {
            rc = TEEC_ERROR_ACCESS_DENIED;
            goto done;
        }
        rc = provider->authorize(provider->ctx, FL_HKS_PURPOSE_UNWRAP, NULL, params);
        if (rc)
            goto done;
    }
    struct fl_hks_blob parts[10] = {{0}};
    size_t offset = 0;
    for (unsigned i = 0; !rc && i < 10; ++i)
        rc = fl_hks_lv(&blobs[2], &offset, parts + i);
    if (!rc && (offset != blobs[2].size || parts[0].size != 65 ||
                parts[2].size != 12 || parts[3].size != 16 || parts[4].size != 32 ||
                parts[6].size != 12 || parts[7].size != 16 || parts[8].size != 4))
        rc = TEEC_ERROR_BAD_PARAMETERS;
    uint8_t shared[32] = {0}, kek[32] = {0};
    uint8_t *material = NULL;
    size_t material_size = 0;
    if (!rc && fl_hks_p256_ecdh(wrapping.material, parts[0].data, parts[0].size, shared))
        rc = TEEC_ERROR_SECURITY;
    if (!rc) {
        memcpy(kek, parts[4].data, 32);
        if (fl_hks_gcm_decrypt(shared, 32, parts[2].data, parts[2].size,
                               parts[1].data, parts[1].size, kek, 32, parts[3].data))
            rc = TEEC_ERROR_SECURITY;
    }
    if (!rc) {
        material_size = fl_hks_read32(parts[8].data);
        if (!material_size || material_size > FL_HKS_MAX_MATERIAL + 20 ||
            material_size != parts[9].size)
            rc = TEEC_ERROR_BAD_PARAMETERS;
    }
    if (!rc) {
        material = malloc(material_size);
        if (!material)
            rc = TEEC_ERROR_OUT_OF_MEMORY;
    }
    if (!rc) {
        memcpy(material, parts[9].data, material_size);
        if (fl_hks_gcm_decrypt(kek, sizeof kek, parts[6].data, parts[6].size,
                               parts[5].data, parts[5].size, material, material_size, parts[7].data))
            rc = TEEC_ERROR_SECURITY;
    }
    if (!rc)
        rc = fl_hks_import(&blobs[0], &(struct fl_hks_blob){(uint32_t)material_size, material},
                           params, out);
    fl_hks_clear(shared, sizeof shared);
    fl_hks_clear(kek, sizeof kek);
    if (material)
        fl_hks_clear(material, material_size);
    free(material);
done:
    fl_hks_clear(&wrapping, sizeof wrapping);
    return rc;
}

static TEEC_Result fl_hks_wrap_key(const struct fl_hks_blob *key_blob,
                                   const struct fl_hks_paramset *params,
                                   TEEC_TempMemoryReference *out) {
    struct fl_hks_key key;
    TEEC_Result rc = fl_hks_open(key_blob, &key);
    if (rc)
        return rc;
    uint32_t algorithm = key.algorithm;
    bool present = false;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_ALGORITHM, &algorithm, &present);
    if (rc)
        goto done;
    if (present && algorithm != key.algorithm && algorithm != FL_HKS_ALG_ECDH)
        rc = TEEC_ERROR_ACCESS_DENIED;
    else if (present && algorithm == FL_HKS_ALG_ECDH && key.algorithm != FL_HKS_ALG_ECC)
        rc = TEEC_ERROR_ACCESS_DENIED;
    else if (!(key.allow_wrap || (key.purpose & FL_HKS_PURPOSE_WRAP)))
        rc = TEEC_ERROR_ACCESS_DENIED;
    fl_hks_clear(&key, sizeof key);
    if (rc)
        return rc;
    static const char aad[] = "libflinux software HUKS WrapKey v1";
    return fl_hks_envelope_seal(0x57484c46u, aad, sizeof aad - 1,
                                key_blob->data, key_blob->size, out);
done:
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_unwrap_key(const struct fl_hks_blob *wrapped,
                                     const struct fl_hks_paramset *params,
                                     TEEC_TempMemoryReference *out) {
    static const char aad[] = "libflinux software HUKS WrapKey v1";
    uint8_t *plain = NULL;
    size_t size = 0;
    TEEC_Result rc = fl_hks_envelope_open(0x57484c46u, aad, sizeof aad - 1, wrapped, &plain, &size);
    if (rc)
        return rc;
    struct fl_hks_key key = {0};
    rc = fl_hks_open(&(struct fl_hks_blob){(uint32_t)size, plain}, &key);
    if (!rc) {
        uint32_t algorithm = key.algorithm;
        bool present = false;
        rc = fl_hks_opt_u32(params, FL_HKS_TAG_ALGORITHM, &algorithm, &present);
        if (!rc && present && algorithm != key.algorithm &&
            !(algorithm == FL_HKS_ALG_ECDH && key.algorithm == FL_HKS_ALG_ECC))
            rc = TEEC_ERROR_ACCESS_DENIED;
    }
    fl_hks_clear(&key, sizeof key);
    if (!rc)
        rc = fl_hks_output(out, plain, size);
    fl_hks_clear(plain, size);
    free(plain);
    return rc;
}

static uint8_t *fl_hks_data_aad(const struct fl_hks_blob *first,
                                const struct fl_hks_blob *second, size_t *size) {
    static const char label[] = "libflinux software HUKS WrapData v1";
    if (first->size > SIZE_MAX - second->size - sizeof label)
        return NULL;
    *size = sizeof label - 1 + first->size + second->size;
    uint8_t *aad = malloc(*size);
    if (!aad)
        return NULL;
    memcpy(aad, label, sizeof label - 1);
    size_t offset = sizeof label - 1;
    if (first->size)
        memcpy(aad + offset, first->data, first->size);
    offset += first->size;
    if (second->size)
        memcpy(aad + offset, second->data, second->size);
    return aad;
}

static TEEC_Result fl_hks_wrap_data(const struct fl_hks_blob *first,
                                    const struct fl_hks_blob *second,
                                    const struct fl_hks_blob *input,
                                    TEEC_TempMemoryReference *out, bool wrap) {
    size_t aad_size;
    uint8_t *aad = fl_hks_data_aad(first, second, &aad_size);
    if (!aad)
        return TEEC_ERROR_OUT_OF_MEMORY;
    TEEC_Result rc;
    if (wrap) {
        rc = fl_hks_envelope_seal(0x44484c46u, aad, aad_size, input->data, input->size, out);
    } else {
        uint8_t *plain;
        size_t size;
        rc = fl_hks_envelope_open(0x44484c46u, aad, aad_size, input, &plain, &size);
        if (!rc)
            rc = fl_hks_output(out, plain, size);
        fl_hks_clear(plain, size);
        free(plain);
    }
    fl_hks_clear(aad, aad_size);
    free(aad);
    return rc;
}

static void fl_hks_hpke_extract(const uint8_t *label, size_t label_size,
                                const uint8_t *ikm, size_t ikm_size, uint8_t prk[32]) {
    static const uint8_t prefix[] = {'H','P','K','E','-','v','1','K','E','M',0,0x10};
    uint8_t input[128];
    size_t size = 0;
    memcpy(input, prefix, sizeof prefix);
    size += sizeof prefix;
    memcpy(input + size, label, label_size);
    size += label_size;
    memcpy(input + size, ikm, ikm_size);
    size += ikm_size;
    fl_hks_hmac_sha256(NULL, 0, input, size, prk);
    fl_hks_clear(input, sizeof input);
}

static void fl_hks_hpke_shared_secret(const uint8_t dh[32], uint8_t secret[32]) {
    static const uint8_t eae_label[] = {'e','a','e','_','p','r','k'};
    static const uint8_t secret_label[] = {'s','h','a','r','e','d','_','s','e','c','r','e','t'};
    static const uint8_t suite[] = {'K','E','M',0,0x10};
    uint8_t prk[32], info[64];
    fl_hks_hpke_extract(eae_label, sizeof eae_label, dh, 32, prk);
    size_t size = 0;
    info[size++] = 0;
    info[size++] = 32;
    memcpy(info + size, "HPKE-v1", 7);
    size += 7;
    memcpy(info + size, suite, sizeof suite);
    size += sizeof suite;
    memcpy(info + size, secret_label, sizeof secret_label);
    size += sizeof secret_label;
    int rc = fl_hks_hkdf_expand_sha256(prk, 32, info, size, secret, 32);
    if (rc)
        fl_hks_clear(secret, 32);
    fl_hks_clear(prk, sizeof prk);
    fl_hks_clear(info, sizeof info);
}

static TEEC_Result fl_hks_kem_public(const struct fl_hks_blob *nested, uint8_t public_key[65]) {
    struct fl_hks_paramset set;
    TEEC_Result rc = fl_hks_paramset_decode(nested->data, nested->size, true, 1, &set);
    if (rc)
        return rc;
    const struct fl_hks_blob *key = NULL;
    rc = fl_hks_get_bytes(&set, FL_HKS_TAG_ASYMMETRIC_PUBLIC_KEY_DATA, &key);
    if (!rc && !key) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
    } else if (!rc) {
        rc = fl_hks_public_from_blob(key, public_key);
    }
    fl_hks_paramset_clear(&set);
    return rc;
}

static TEEC_Result fl_hks_kem_private(const struct fl_hks_blob *nested, uint8_t private_key[32]) {
    struct fl_hks_paramset set;
    TEEC_Result rc = fl_hks_paramset_decode(nested->data, nested->size, true, 1, &set);
    if (rc)
        return rc;
    const struct fl_hks_blob *key = NULL;
    rc = fl_hks_get_bytes(&set, FL_HKS_TAG_ASYMMETRIC_PRIVATE_KEY_DATA, &key);
    if (!rc && (!key || !key->data || !key->size)) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
    } else if (!rc && key->size == 32) {
        memcpy(private_key, key->data, 32);
        uint8_t public_key[65];
        if (fl_hks_p256_public(private_key, public_key))
            rc = TEEC_ERROR_BAD_PARAMETERS;
        fl_hks_clear(public_key, sizeof public_key);
    } else if (!rc) {
        struct fl_hks_key decoded = {0};
        rc = fl_hks_open(key, &decoded);
        if (!rc && (decoded.algorithm != FL_HKS_ALG_ECC || decoded.public_only))
            rc = TEEC_ERROR_BAD_PARAMETERS;
        if (!rc)
            memcpy(private_key, decoded.material, 32);
        fl_hks_clear(&decoded, sizeof decoded);
    }
    fl_hks_paramset_clear(&set);
    return rc;
}

static TEEC_Result fl_hks_encapsulate(const struct fl_hks_blob blobs[2],
                                      TEEC_TempMemoryReference *encapsulated,
                                      TEEC_TempMemoryReference *secret_out) {
    if (!encapsulated || !secret_out)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (encapsulated->size < 65 || secret_out->size < 32) {
        if (encapsulated->size < 65)
            encapsulated->size = 65;
        if (secret_out->size < 32)
            secret_out->size = 32;
        return TEEC_ERROR_SHORT_BUFFER;
    }
    if (!encapsulated->buffer || !secret_out->buffer)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint8_t public_key[65], private_key[32], ephemeral_public[65], dh[32], secret[32];
    TEEC_Result rc = fl_hks_kem_public(&blobs[1], public_key);
    if (!rc && fl_hks_p256_generate_provider(private_key, ephemeral_public))
        rc = TEEC_ERROR_SECURITY;
    if (!rc && fl_hks_p256_ecdh(private_key, public_key, 65, dh))
        rc = TEEC_ERROR_SECURITY;
    if (!rc) {
        fl_hks_hpke_shared_secret(dh, secret);
        rc = fl_hks_output(encapsulated, ephemeral_public, 65);
        if (!rc)
            rc = fl_hks_output(secret_out, secret, 32);
    }
    fl_hks_clear(public_key, sizeof public_key);
    fl_hks_clear(private_key, sizeof private_key);
    fl_hks_clear(ephemeral_public, sizeof ephemeral_public);
    fl_hks_clear(dh, sizeof dh);
    fl_hks_clear(secret, sizeof secret);
    return rc;
}

static TEEC_Result fl_hks_decapsulate(const struct fl_hks_blob blobs[3],
                                      TEEC_TempMemoryReference *secret_out) {
    if (blobs[2].size != 65 || !blobs[2].data || !secret_out)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (secret_out->size < 32) {
        secret_out->size = 32;
        return TEEC_ERROR_SHORT_BUFFER;
    }
    if (!secret_out->buffer)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint8_t private_key[32], dh[32], secret[32];
    TEEC_Result rc = fl_hks_kem_private(&blobs[1], private_key);
    if (!rc && fl_hks_p256_ecdh(private_key, blobs[2].data, 65, dh))
        rc = TEEC_ERROR_SECURITY;
    if (!rc) {
        fl_hks_hpke_shared_secret(dh, secret);
        rc = fl_hks_output(secret_out, secret, 32);
    }
    fl_hks_clear(private_key, sizeof private_key);
    fl_hks_clear(dh, sizeof dh);
    fl_hks_clear(secret, sizeof secret);
    return rc;
}
