// SPDX-License-Identifier: GPL-2.0-only
#include "software.h"

static uint64_t fl_hks_read64(const uint8_t *p) {
    return (uint64_t)fl_hks_read32(p) | (uint64_t)fl_hks_read32(p + 4) << 32;
}

static void fl_hks_write64(uint8_t *p, uint64_t v) {
    fl_hks_write32(p, (uint32_t)v);
    fl_hks_write32(p + 4, (uint32_t)(v >> 32));
}

static void fl_hks_operation_free(struct fl_hks_operation *operation) {
    if (operation) {
        fl_hks_cbc_cleanup(&operation->cbc);
        EVP_CIPHER_CTX_free(operation->gcm);
        HMAC_CTX_free(operation->hmac);
        fl_hks_clear(operation, sizeof *operation);
        free(operation);
    }
}

static struct fl_hks_operation *fl_hks_operation_find(struct session *session, uint64_t handle) {
    struct fl_hks_operation *operation = session->huks_ops;
    while (operation && operation->handle != handle)
        operation = operation->next;
    return operation;
}

// IsSeHandle reserves any nonzero upper word of the 8-byte ABI for SE.
// Allocate across live sessions under the simulator guard. Input lookup
// remains session-local and compares all 64 bits.
static TEEC_Result fl_hks_new_operation_id(uint64_t *out) {
    for (unsigned attempt = 0; attempt < 10; ++attempt) {
        uint32_t id;
        if (fl_hks_provider_random(&id, sizeof id))
            return TEEC_ERROR_SECURITY;
        if (!id)
            continue;
        unsigned i = 0;
        while (i < NSESSION && !fl_hks_operation_find(&sessions[i], id))
            ++i;
        if (i == NSESSION) {
            *out = id;
            return TEEC_SUCCESS;
        }
    }
    return TEEC_ERROR_SECURITY;
}

static void fl_hks_operation_drop(struct session *session, struct fl_hks_operation *target) {
    struct fl_hks_operation **link = (struct fl_hks_operation **)&session->huks_ops;
    while (*link && *link != target)
        link = &(*link)->next;
    if (*link)
        *link = target->next;
    fl_hks_operation_free(target);
}

static TEEC_Result fl_hks_operation_validate_params(const struct fl_hks_operation *operation,
                                                     const struct fl_hks_paramset *params) {
    uint32_t value;
    bool present;
    TEEC_Result rc = fl_hks_opt_u32(params, FL_HKS_TAG_ALGORITHM, &value, &present);
    if (rc)
        return rc;
    if (present && value != operation->algorithm &&
        !(operation->algorithm == FL_HKS_ALG_ECC && value == FL_HKS_ALG_ECDH))
        return TEEC_ERROR_ACCESS_DENIED;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_PURPOSE, &value, &present);
    if (rc)
        return rc;
    if (present && value != operation->purpose)
        return TEEC_ERROR_ACCESS_DENIED;
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_KEY_SIZE, &value, &present);
    if (rc)
        return rc;
    if (present) {
        uint32_t bits = operation->algorithm == FL_HKS_ALG_ECC ? 256u :
                        operation->algorithm == FL_HKS_ALG_RSA ? operation->key_bits :
                        operation->key_size * 8u;
        if (value != bits)
            return TEEC_ERROR_ACCESS_DENIED;
    }
    rc = fl_hks_opt_u32(params, FL_HKS_TAG_DIGEST, &value, &present);
    if (rc)
        return rc;
    if (present && value != operation->digest)
        return TEEC_ERROR_ACCESS_DENIED;
    if (operation->algorithm == FL_HKS_ALG_AES || operation->algorithm == FL_HKS_ALG_RSA) {
        value = operation->mode;
        rc = fl_hks_opt_u32(params, FL_HKS_TAG_BLOCK_MODE, &value, &present);
        if (rc)
            return rc;
        if (present && value != operation->mode)
            return TEEC_ERROR_ACCESS_DENIED;
        value = operation->padding;
        rc = fl_hks_opt_u32(params, FL_HKS_TAG_PADDING, &value, &present);
        if (rc)
            return rc;
        if (present && value != operation->padding)
            return TEEC_ERROR_ACCESS_DENIED;
    }
    return TEEC_SUCCESS;
}

static TEEC_Result fl_hks_operation_init(struct session *session, TEEC_Operation *op) {
    struct fl_hks_paramset wrapper, params;
    struct fl_hks_blob blobs[2];
    TEEC_Result rc = fl_hks_wrapper(op, &wrapper, blobs, 2);
    if (rc)
        return rc;
    rc = fl_hks_decode(&blobs[1], &params);
    if (rc)
        goto wrapper_done;
    struct fl_hks_key key;
    uint32_t purpose = 0;
    rc = fl_hks_get_u32(&params, FL_HKS_TAG_PURPOSE, &purpose, true);
    if (!rc && (!purpose || (purpose & (purpose - 1)) || (purpose & ~0x1ffu)))
        rc = TEEC_ERROR_BAD_PARAMETERS;
    if (!rc)
        rc = fl_hks_use_key(&blobs[0], &params, purpose, &key);
    if (rc)
        goto params_done;
    unsigned operations = 0;
    for (struct fl_hks_operation *item = session->huks_ops; item; item = item->next)
        ++operations;
    if (operations >= 16) {
        rc = TEEC_ERROR_OUT_OF_MEMORY;
        goto key_done;
    }
    struct fl_hks_operation *operation = calloc(1, sizeof *operation);
    if (!operation) {
        rc = TEEC_ERROR_OUT_OF_MEMORY;
        goto key_done;
    }
    operation->algorithm = key.algorithm;
    operation->purpose = purpose;
    operation->digest = key.digest;
    operation->key_size = key.material_size;
    operation->key_bits = key.key_size;
    operation->material_size = key.material_size;
    operation->padding = key.padding;
    operation->mode = key.mode;
    operation->public_only = key.public_only;
    memcpy(operation->key, key.material, key.material_size);
    memcpy(operation->public_key, key.public_key, sizeof key.public_key);
    if (key.algorithm == FL_HKS_ALG_AES &&
        (purpose == FL_HKS_PURPOSE_ENCRYPT || purpose == FL_HKS_PURPOSE_DECRYPT) &&
        key.mode == FL_HKS_MODE_CBC) {
        const struct fl_hks_blob *iv = NULL, *tag = NULL, *aad = NULL;
        operation->encrypt = purpose == FL_HKS_PURPOSE_ENCRYPT;
        rc = fl_hks_cbc_iv_param(&params, &iv);
        if (!rc)
            rc = fl_hks_get_bytes(&params, FL_HKS_TAG_AE_TAG, &tag);
        if (!rc)
            rc = fl_hks_get_bytes(&params, FL_HKS_TAG_ASSOCIATED_DATA, &aad);
        if (rc || !iv || !iv->data || iv->size != 16 || tag || (aad && aad->size) ||
            fl_hks_cbc_start(&operation->cbc, key.material, key.material_size, key.padding,
                             operation->encrypt, iv->data, 16)) {
            rc = rc ? rc : TEEC_ERROR_BAD_PARAMETERS;
            goto operation_done;
        }
    } else if (key.algorithm == FL_HKS_ALG_RSA &&
               (purpose == FL_HKS_PURPOSE_ENCRYPT || purpose == FL_HKS_PURPOSE_DECRYPT ||
                purpose == FL_HKS_PURPOSE_SIGN || purpose == FL_HKS_PURPOSE_VERIFY)) {
        operation->encrypt = purpose == FL_HKS_PURPOSE_ENCRYPT;
        if (((purpose == FL_HKS_PURPOSE_DECRYPT || purpose == FL_HKS_PURPOSE_SIGN) &&
             key.public_only) ||
            ((purpose == FL_HKS_PURPOSE_SIGN || purpose == FL_HKS_PURPOSE_VERIFY) &&
             (key.padding != FL_HKS_PADDING_PKCS1_V1_5 && key.padding != FL_HKS_PADDING_PSS)) ||
            ((purpose == FL_HKS_PURPOSE_ENCRYPT || purpose == FL_HKS_PURPOSE_DECRYPT) &&
             key.padding == FL_HKS_PADDING_PSS)) {
            rc = TEEC_ERROR_NOT_SUPPORTED;
            goto operation_done;
        }
        operation->rsa_in_len = 0;
    } else if (key.algorithm == FL_HKS_ALG_AES &&
        (purpose == FL_HKS_PURPOSE_ENCRYPT || purpose == FL_HKS_PURPOSE_DECRYPT)) {
        const struct fl_hks_blob *nonce = NULL, *aad = NULL, *tag = NULL;
        rc = fl_hks_get_bytes(&params, FL_HKS_TAG_NONCE, &nonce);
        if (!rc)
            rc = fl_hks_get_bytes(&params, FL_HKS_TAG_ASSOCIATED_DATA, &aad);
        if (!rc)
            rc = fl_hks_get_bytes(&params, FL_HKS_TAG_AE_TAG, &tag);
        if (rc || !nonce || !nonce->data || !fl_hks_nonce_valid(nonce->size) || (tag && tag->size != 16)) {
            rc = TEEC_ERROR_BAD_PARAMETERS;
            goto operation_done;
        }
        operation->encrypt = purpose == FL_HKS_PURPOSE_ENCRYPT;
        if (tag)
            memcpy(operation->tag, tag->data, 16);
        operation->gcm = fl_hks_gcm_init(operation->encrypt, key.material, key.material_size,
                                          nonce->data, nonce->size, aad ? aad->data : NULL,
                                          aad ? aad->size : 0);
        if (!operation->gcm) {
            rc = TEEC_ERROR_SECURITY;
            goto operation_done;
        }
    } else if (key.algorithm == FL_HKS_ALG_ECC &&
               (purpose == FL_HKS_PURPOSE_SIGN || purpose == FL_HKS_PURPOSE_VERIFY)) {
        if (key.digest != FL_HKS_DIGEST_SHA256 || (purpose == FL_HKS_PURPOSE_SIGN && key.public_only)) {
            rc = TEEC_ERROR_NOT_SUPPORTED;
            goto operation_done;
        }
        SHA256_Init(&operation->hash);
    } else if (key.algorithm == FL_HKS_ALG_HMAC && purpose == FL_HKS_PURPOSE_MAC &&
               key.digest == FL_HKS_DIGEST_SHA256) {
        operation->hmac = HMAC_CTX_new();
        if (!operation->hmac || !HMAC_Init_ex(operation->hmac, key.material, key.material_size,
                                               EVP_sha256(), NULL)) {
            rc = TEEC_ERROR_SECURITY;
            goto operation_done;
        }
    } else {
        rc = TEEC_ERROR_NOT_SUPPORTED;
        goto operation_done;
    }
    rc = fl_hks_new_operation_id(&operation->handle);
    if (rc)
        goto operation_done;
    uint8_t handle[8];
    fl_hks_write64(handle, operation->handle);
    rc = fl_hks_output(&op->params[1].tmpref, handle, sizeof handle);
    if (rc)
        goto operation_done;
    rc = fl_hks_output(&op->params[2].tmpref, NULL, 0);
    if (rc)
        goto operation_done;
    operation->active = true;
    operation->next = session->huks_ops;
    session->huks_ops = operation;
    operation = NULL;
operation_done:
    fl_hks_operation_free(operation);
key_done:
    fl_hks_clear(&key, sizeof key);
params_done:
    fl_hks_paramset_clear(&params);
wrapper_done:
    fl_hks_paramset_clear(&wrapper);
    return rc;
}

static TEEC_Result fl_hks_operation_update(struct session *session, TEEC_Operation *op,
                                           TEEC_TempMemoryReference *out) {
    struct fl_hks_paramset wrapper, params;
    struct fl_hks_blob blobs[3];
    TEEC_Result rc = fl_hks_wrapper(op, &wrapper, blobs, 3);
    if (rc)
        return rc;
    rc = fl_hks_decode(&blobs[1], &params);
    if (rc)
        goto wrapper_done;
    if (blobs[0].size != 8 || !blobs[0].data) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto params_done;
    }
    struct fl_hks_operation *operation = fl_hks_operation_find(session, fl_hks_read64(blobs[0].data));
    if (!operation || !operation->active) {
        rc = TEEC_ERROR_BAD_STATE;
        goto params_done;
    }
    rc = fl_hks_operation_validate_params(operation, &params);
    if (rc) {
        fl_hks_operation_drop(session, operation);
        goto params_done;
    }
    if (blobs[2].size && !blobs[2].data) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        fl_hks_operation_drop(session, operation);
        goto params_done;
    }
    size_t input_size = blobs[2].size;
    if (operation->algorithm == FL_HKS_ALG_AES && operation->mode == FL_HKS_MODE_CBC) {
        size_t need = fl_hks_cbc_update_size(&operation->cbc, input_size);
        if ((need && !out) || (out && out->size < need)) {
            if (out)
                out->size = (uint32_t)need;
            rc = out ? TEEC_ERROR_SHORT_BUFFER : TEEC_ERROR_BAD_PARAMETERS;
        } else {
            uint8_t *buffer = malloc(need ? need : 1);
            if (!buffer) {
                rc = TEEC_ERROR_OUT_OF_MEMORY;
            } else {
                size_t ulen = need;
                int crc = fl_hks_cbc_update(&operation->cbc, buffer, &ulen,
                                            blobs[2].data, input_size);
                rc = crc ? TEEC_ERROR_BAD_PARAMETERS :
                           (out ? fl_hks_output(out, buffer, ulen) : TEEC_SUCCESS);
                fl_hks_clear(buffer, need);
                free(buffer);
            }
        }
    } else if (operation->algorithm == FL_HKS_ALG_AES) {
        if (!out || (out && out->size < input_size)) {
            if (out)
                out->size = (uint32_t)input_size;
            rc = out ? TEEC_ERROR_SHORT_BUFFER : TEEC_ERROR_BAD_PARAMETERS;
        } else {
            uint8_t *buffer = malloc(input_size ? input_size : 1);
            if (!buffer) {
                rc = TEEC_ERROR_OUT_OF_MEMORY;
            } else {
                if (input_size)
                    memcpy(buffer, blobs[2].data, input_size);
                rc = fl_hks_gcm_run(operation->gcm, buffer, input_size)
                         ? fl_hks_output(out, buffer, input_size) : TEEC_ERROR_SECURITY;
                fl_hks_clear(buffer, input_size);
                free(buffer);
            }
        }
    } else if (operation->algorithm == FL_HKS_ALG_RSA) {
        if (operation->rsa_in_len + input_size > sizeof operation->rsa_in) {
            rc = TEEC_ERROR_BAD_PARAMETERS;
        } else {
            if (input_size)
                memcpy(operation->rsa_in + operation->rsa_in_len, blobs[2].data, input_size);
            operation->rsa_in_len += (uint32_t)input_size;
            rc = out ? fl_hks_output(out, NULL, 0) : TEEC_SUCCESS;
        }
    } else if (operation->algorithm == FL_HKS_ALG_ECC) {
        SHA256_Update(&operation->hash, blobs[2].data, input_size);
        rc = out ? fl_hks_output(out, NULL, 0) : TEEC_SUCCESS;
    } else if (operation->algorithm == FL_HKS_ALG_HMAC) {
        rc = HMAC_Update(operation->hmac, blobs[2].data, input_size)
                 ? (out ? fl_hks_output(out, NULL, 0) : TEEC_SUCCESS) : TEEC_ERROR_SECURITY;
    } else {
        rc = TEEC_ERROR_NOT_SUPPORTED;
    }
    if (rc)
        fl_hks_operation_drop(session, operation);
params_done:
    fl_hks_paramset_clear(&params);
wrapper_done:
    fl_hks_paramset_clear(&wrapper);
    return rc;
}

static TEEC_Result fl_hks_operation_finish(struct session *session, TEEC_Operation *op,
                                           TEEC_TempMemoryReference *out) {
    struct fl_hks_paramset wrapper, params;
    struct fl_hks_blob blobs[3];
    TEEC_Result rc = fl_hks_wrapper(op, &wrapper, blobs, 3);
    if (rc)
        return rc;
    rc = fl_hks_decode(&blobs[1], &params);
    if (rc)
        goto wrapper_done;
    if (blobs[0].size != 8 || !blobs[0].data) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto params_done;
    }
    struct fl_hks_operation *operation = fl_hks_operation_find(session, fl_hks_read64(blobs[0].data));
    if (!operation || !operation->active) {
        rc = TEEC_ERROR_BAD_STATE;
        goto params_done;
    }
    rc = fl_hks_operation_validate_params(operation, &params);
    if (rc) {
        fl_hks_operation_drop(session, operation);
        goto params_done;
    }
    if (blobs[2].size && !blobs[2].data) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        fl_hks_operation_drop(session, operation);
        goto params_done;
    }
    size_t input_size = blobs[2].size;
    if (operation->algorithm == FL_HKS_ALG_AES && operation->mode == FL_HKS_MODE_CBC) {
        size_t cap = input_size + 64;
        uint8_t *buffer = malloc(cap);
        if (!buffer) {
            rc = TEEC_ERROR_OUT_OF_MEMORY;
            goto finish_done;
        }
        size_t ulen = cap;
        int crc = fl_hks_cbc_update(&operation->cbc, buffer, &ulen,
                                    blobs[2].data, input_size);
        size_t fcap = cap - ulen;
        int frc = crc ? crc : fl_hks_cbc_finish(&operation->cbc, buffer + ulen, &fcap, NULL, 0);
        if (!frc) {
            rc = out ? fl_hks_output(out, buffer, ulen + fcap) : TEEC_ERROR_BAD_PARAMETERS;
        } else {
            if (out && frc == 1 && fcap <= UINT32_MAX)
                out->size = (uint32_t)fcap;
            rc = frc == 1 ? TEEC_ERROR_SHORT_BUFFER :
                 frc == -3 ? TEEC_ERROR_SECURITY : TEEC_ERROR_BAD_PARAMETERS;
        }
        fl_hks_clear(buffer, cap);
        free(buffer);
        goto finish_done;
    }
    if (operation->algorithm == FL_HKS_ALG_RSA) {
        struct fl_hks_key view = {0};
        view.algorithm = operation->algorithm;
        view.purpose = operation->purpose;
        view.key_size = operation->key_bits;
        view.digest = operation->digest;
        view.padding = operation->padding;
        view.mode = operation->mode;
        view.public_only = operation->public_only;
        view.material_size = operation->material_size;
        memcpy(view.material, operation->key, operation->material_size);
        if (operation->purpose == FL_HKS_PURPOSE_VERIFY) {
            struct fl_hks_blob msg = {operation->rsa_in_len, operation->rsa_in};
            struct fl_hks_blob sig = {(uint32_t)input_size, blobs[2].data};
            rc = fl_hks_rsa_sign_verify_data(&view, &params, &msg, &sig, out, false);
        } else {
            if (operation->rsa_in_len + input_size > sizeof operation->rsa_in) {
                rc = TEEC_ERROR_BAD_PARAMETERS;
            } else {
                if (input_size)
                    memcpy(operation->rsa_in + operation->rsa_in_len, blobs[2].data, input_size);
                operation->rsa_in_len += (uint32_t)input_size;
                struct fl_hks_blob data = {operation->rsa_in_len, operation->rsa_in};
                if (operation->purpose == FL_HKS_PURPOSE_SIGN)
                    rc = !out ? TEEC_ERROR_BAD_PARAMETERS :
                                fl_hks_rsa_sign_verify_data(&view, &params, &data, NULL, out, true);
                else
                    rc = fl_hks_rsa_crypt(&view, &data, out, operation->encrypt);
            }
        }
        fl_hks_clear(&view, sizeof view);
        goto finish_done;
    }
    size_t needed = input_size;
    if (operation->algorithm == FL_HKS_ALG_AES && operation->encrypt)
        needed += 16;
    else if (operation->algorithm == FL_HKS_ALG_ECC && operation->purpose == FL_HKS_PURPOSE_SIGN)
        needed = 80;
    else if (operation->algorithm == FL_HKS_ALG_HMAC)
        needed = 32;
    else if (operation->algorithm == FL_HKS_ALG_ECC)
        needed = 0;
    bool needs_output = (operation->algorithm == FL_HKS_ALG_HMAC) ||
                        (operation->algorithm == FL_HKS_ALG_AES) ||
                        (operation->algorithm == FL_HKS_ALG_ECC &&
                         operation->purpose == FL_HKS_PURPOSE_SIGN);
    if ((needs_output && !out) || (out && out->size < needed)) {
        if (out)
            out->size = (uint32_t)needed;
        rc = out ? TEEC_ERROR_SHORT_BUFFER : TEEC_ERROR_BAD_PARAMETERS;
        fl_hks_operation_drop(session, operation);
        goto params_done;
    }
    uint8_t *buffer = calloc(1, needed ? needed : 1);
    if (!buffer) {
        rc = TEEC_ERROR_OUT_OF_MEMORY;
        fl_hks_operation_drop(session, operation);
        goto params_done;
    }
    if (operation->algorithm == FL_HKS_ALG_AES) {
        if (input_size)
            memcpy(buffer, blobs[2].data, input_size);
        if (!fl_hks_gcm_run(operation->gcm, buffer, input_size)) {
            rc = TEEC_ERROR_SECURITY;
        } else if (operation->encrypt) {
            if (!fl_hks_gcm_finish(operation->gcm, true, buffer + input_size))
                rc = TEEC_ERROR_SECURITY;
        } else {
            const struct fl_hks_blob *tag = NULL;
            rc = fl_hks_get_bytes(&params, FL_HKS_TAG_AE_TAG, &tag);
            if (!rc && tag) {
                if (tag->size != 16)
                    rc = TEEC_ERROR_BAD_PARAMETERS;
                else
                    memcpy(operation->tag, tag->data, 16);
            }
            if (!rc && !fl_hks_gcm_finish(operation->gcm, false, operation->tag)) {
                fl_hks_clear(buffer, input_size);
                rc = TEEC_ERROR_SECURITY;
            }
        }
    } else if (operation->algorithm == FL_HKS_ALG_ECC) {
        if (operation->purpose == FL_HKS_PURPOSE_SIGN)
            SHA256_Update(&operation->hash, blobs[2].data, input_size);
        uint8_t hash[32];
        SHA256_Final(hash, &operation->hash);
        if (operation->purpose == FL_HKS_PURPOSE_SIGN) {
            size_t signature_size = needed;
            if (fl_hks_p256_sign(operation->key, hash, buffer, &signature_size))
                rc = TEEC_ERROR_SECURITY;
            else
                needed = signature_size;
        } else if (!input_size || !blobs[2].data ||
                   !fl_hks_p256_verify(operation->public_key, 65, hash,
                                       blobs[2].data, blobs[2].size)) {
            rc = TEEC_ERROR_SECURITY;
        }
        fl_hks_clear(hash, sizeof hash);
    } else if (operation->algorithm == FL_HKS_ALG_HMAC) {
        unsigned len;
        if (!HMAC_Update(operation->hmac, blobs[2].data, input_size) ||
            !HMAC_Final(operation->hmac, buffer, &len) || len != 32)
            rc = TEEC_ERROR_SECURITY;
    } else {
        rc = TEEC_ERROR_NOT_SUPPORTED;
    }
    if (!rc && out)
        rc = fl_hks_output(out, buffer, needed);
    fl_hks_clear(buffer, needed ? needed : 1);
    free(buffer);
finish_done:
    fl_hks_operation_drop(session, operation);
params_done:
    fl_hks_paramset_clear(&params);
wrapper_done:
    fl_hks_paramset_clear(&wrapper);
    return rc;
}

static TEEC_Result fl_hks_operation_abort(struct session *session, TEEC_Operation *op) {
    struct fl_hks_paramset wrapper, params;
    struct fl_hks_blob blobs[2];
    TEEC_Result rc = fl_hks_wrapper(op, &wrapper, blobs, 2);
    if (rc)
        return rc;
    rc = fl_hks_decode(&blobs[1], &params);
    if (rc)
        goto wrapper_done;
    if (blobs[0].size != 8 || !blobs[0].data) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto params_done;
    }
    struct fl_hks_operation *operation = fl_hks_operation_find(session, fl_hks_read64(blobs[0].data));
    if (!operation)
        rc = TEEC_ERROR_BAD_STATE;
    else
        fl_hks_operation_drop(session, operation);
params_done:
    fl_hks_paramset_clear(&params);
wrapper_done:
    fl_hks_paramset_clear(&wrapper);
    return rc;
}

static void fl_hks_close_operations(struct session *session) {
    struct fl_hks_operation *operation = session->huks_ops;
    session->huks_ops = NULL;
    while (operation) {
        struct fl_hks_operation *next = operation->next;
        fl_hks_operation_free(operation);
        operation = next;
    }
}
