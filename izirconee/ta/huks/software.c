// SPDX-License-Identifier: GPL-2.0-only
#include "software.h"
#include "transfer.inc"
#ifdef __Fuchsia__
#include <stdio.h>
#include <zircon/syscalls.h>
// Distinguish unsupported policy families without disclosing alias,
// material, user identity, or buffers. Only finite enum values are logged.
static void hks_policy_failure(const struct fl_hks_paramset *set, uint32_t kind, TEEC_Result rc) {
    uint32_t alg = 0, mode = 0, bits = 0, digest = 0, purpose = 0, padding = 0;
    fl_hks_get_u32(set, FL_HKS_TAG_ALGORITHM, &alg, false);
    fl_hks_get_u32(set, FL_HKS_TAG_BLOCK_MODE, &mode, false);
    fl_hks_get_u32(set, FL_HKS_TAG_KEY_SIZE, &bits, false);
    fl_hks_get_u32(set, FL_HKS_TAG_DIGEST, &digest, false);
    fl_hks_get_u32(set, FL_HKS_TAG_PURPOSE, &purpose, false);
    fl_hks_get_u32(set, FL_HKS_TAG_PADDING, &padding, false);
    static unsigned samples[16];
    unsigned n = ++samples[(alg ^ (mode >> 3) ^ digest ^ purpose ^ (padding << 5)) & 15];
    if (n > 2 && (n & (n-1)))
        return;
    char line[192];
    snprintf(line, sizeof line,
             "FL_HUKS_POLICY alg=%u mode=%u bits=%u digest=%u purpose=%u kind=%u result=%x n=%u padding=%u\n",
             alg <= 255 ? alg : 0, mode <= 255 ? mode : 0, bits <= 8192 ? bits : 0,
             digest <= 64 ? digest : 0, purpose <= 511 ? purpose : 0, kind <= 2 ? kind : 3, rc, n,
             padding <= 255 ? padding : 0);
    zx_debug_write(line, strlen(line));
}
#endif

static TEEC_Result fl_hks_upgrade_data(const struct fl_hks_blob *first,
                                       const struct fl_hks_blob *second,
                                       const struct fl_hks_blob *input,
                                       TEEC_TempMemoryReference *out) {
    size_t aad_size;
    uint8_t *aad = fl_hks_data_aad(first, second, &aad_size);
    if (!aad)
        return TEEC_ERROR_OUT_OF_MEMORY;
    uint8_t *plain;
    size_t size;
    TEEC_Result rc = fl_hks_envelope_open(0x44484c46u, aad, aad_size, input, &plain, &size);
    if (!rc)
        rc = fl_hks_envelope_seal(0x44484c46u, aad, aad_size, plain, size, out);
    fl_hks_clear(plain, size);
    free(plain);
    fl_hks_clear(aad, aad_size);
    free(aad);
    return rc;
}

static TEEC_Result huks_dispatch(struct session *session, uint32_t cmd, TEEC_Operation *op) {
    static uint32_t cmd_hits[64];
    const struct fl_huks_command *command = fl_huks_command(cmd);
    if (!command)
        return TEEC_ERROR_NOT_SUPPORTED;
    if (!op || op->paramTypes != command->types)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (cmd < 64 && cmd != FL_HUKS_DFX_INFO && cmd_hits[cmd] != UINT32_MAX)
        ++cmd_hits[cmd];
    for (unsigned i = 0; i < 4; ++i) {
        unsigned type = (command->types >> (4 * i)) & 15;
        if (type >= TEEC_MEMREF_TEMP_INPUT && type <= TEEC_MEMREF_TEMP_INOUT) {
            if (op->params[i].tmpref.size > FL_SERVICE_MAX_BYTES ||
                (op->params[i].tmpref.size && !op->params[i].tmpref.buffer))
                return TEEC_ERROR_BAD_PARAMETERS;
        }
    }
    const struct fl_huks_provider *provider = fl_hks_provider();
    if (provider->invoke)
        return provider->invoke(provider->ctx, session, cmd, op, NULL);
    if (cmd == FL_HUKS_INIT)
        return fl_hks_operation_init(session, op);
    if (cmd == FL_HUKS_UPDATE || cmd == FL_HUKS_UPDATE_NO_OUTPUT)
        return fl_hks_operation_update(session, op,
            cmd == FL_HUKS_UPDATE ? &op->params[1].tmpref : NULL);
    if (cmd == FL_HUKS_FINISH || cmd == FL_HUKS_FINISH_NO_OUTPUT)
        return fl_hks_operation_finish(session, op,
            cmd == FL_HUKS_FINISH ? &op->params[1].tmpref : NULL);
    if (cmd == FL_HUKS_ABORT)
        return fl_hks_operation_abort(session, op);
    if (cmd == FL_HUKS_RANDOM) {
        TEEC_TempMemoryReference *out = &op->params[0].tmpref;
        if (!out->buffer || !out->size || out->size > 1024)
            return TEEC_ERROR_BAD_PARAMETERS;
        return fl_hks_provider_random(out->buffer, out->size) ? TEEC_ERROR_SECURITY : TEEC_SUCCESS;
    }
    if (cmd == FL_HUKS_DFX_INFO) {
        TEEC_TempMemoryReference *out = &op->params[1].tmpref;
        if (!out->buffer)
            return TEEC_ERROR_BAD_PARAMETERS;

        struct fl_hks_param entries[64];
        uint32_t count = 0;
        for (unsigned i = 1; i < 64; ++i) {
            if (!cmd_hits[i])
                continue;
            entries[count].tag = 0x20000000u | (0x1000u + i);
            entries[count].uint32_param = cmd_hits[i];
            ++count;
        }
        size_t size = out->size;
        TEEC_Result drc = fl_hks_paramset_encode(entries, count, out->buffer, &size);
        if (!drc || drc == TEEC_ERROR_SHORT_BUFFER)
            out->size = (uint32_t)size;
        return drc;
    }

    struct fl_hks_paramset wrapper = {0}, params = {0}, extra = {0};
    struct fl_hks_blob blobs[4] = {{0}};
    TEEC_Result rc = TEEC_SUCCESS;
    switch (cmd) {
    case FL_HUKS_GENERATE_KEY:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 3);
        if (!rc)
            rc = fl_hks_decode(&blobs[1], &params);
        if (!rc) {
            // OH HksCoreGenerateKey uses keyIn only for agreement. Never
            // silently generate independent random material for that mode.
            uint32_t kind = 0;
            rc = fl_hks_get_u32(&params, FL_HKS_TAG_KEY_GENERATE_TYPE, &kind, false);
            if (!rc && kind != 0)
                rc = TEEC_ERROR_NOT_SUPPORTED;
            if (!rc) {
                // Only local scratch and a read-only, already initialized
                // installation are used by the software generation path.
                bool detached = op == private_generation &&
                    provider == fl_huks_software_provider() && fl_hks_installation.ready;
                if (detached) {
                    pthread_mutex_unlock(&guard);
#ifdef FL_TEE_GATE_TEST
                    extern void tc_test_generation_window(void);
                    tc_test_generation_window();
#endif
                }
#ifdef __Fuchsia__
                zx_time_t start = zx_clock_get_monotonic();
#endif
                rc = fl_hks_generate(&blobs[0], &params, &op->params[1].tmpref);
#ifdef __Fuchsia__
                zx_time_t end = zx_clock_get_monotonic();
#endif
                if (detached)
                    pthread_mutex_lock(&guard);
#ifdef __Fuchsia__
                #ifndef IZ_INTEGRATED
                if (end - start >= 100000000)
#endif
                {
                    uint32_t alg = 0, bits = 0;
                    fl_hks_get_u32(&params, FL_HKS_TAG_ALGORITHM, &alg, false);
                    fl_hks_get_u32(&params, FL_HKS_TAG_KEY_SIZE, &bits, false);
                    char line[112];
                    snprintf(line, sizeof line,
                             "FL_HUKS_GEN alg=%u bits=%u start_ms=%ld work_ms=%ld detached=%u\n",
                             alg <= 255 ? alg : 0, bits <= 8192 ? bits : 0,
                             (long)(start / 1000000), (long)((end - start) / 1000000),
                             (unsigned)detached);
                    zx_debug_write(line, strlen(line));
                }
#endif
            }
#ifdef __Fuchsia__
            if (rc)
                hks_policy_failure(&params, kind, rc);
#endif
        }
        break;
    case FL_HUKS_IMPORT_KEY:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 3);
        if (!rc)
            rc = fl_hks_decode(&blobs[2], &params);
        if (!rc)
            rc = fl_hks_import(&blobs[0], &blobs[1], &params, &op->params[1].tmpref);
#ifdef __Fuchsia__
        if (rc)
            hks_policy_failure(&params, 0, rc);
#endif
        break;
    case FL_HUKS_IMPORT_WRAPPED_KEY:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 4);
        if (!rc)
            rc = fl_hks_decode(&blobs[3], &params);
        if (!rc)
            rc = fl_hks_import_wrapped(blobs, &params, &op->params[1].tmpref);
        break;
    case FL_HUKS_EXPORT_PUBLIC_KEY:
    case FL_HUKS_ATTEST_KEY: {
        rc = fl_hks_wrapper(op, &wrapper, blobs, 2);
        if (!rc)
            rc = fl_hks_decode(&blobs[1], &params);
        struct fl_hks_key key = {0};
        if (!rc)
            rc = fl_hks_open(&blobs[0], &key);
        if (!rc)
            rc = fl_hks_validate_key_query(&key, &params);
        if (!rc && cmd == FL_HUKS_EXPORT_PUBLIC_KEY) {
            if (key.algorithm == FL_HKS_ALG_ECC)
                rc = fl_hks_output(&op->params[1].tmpref, key.public_key, sizeof key.public_key);
            else if (key.algorithm == FL_HKS_ALG_RSA)
                rc = fl_hks_rsa_export_public(&key, &op->params[1].tmpref);
            else
                rc = TEEC_ERROR_NOT_SUPPORTED;
        } else if (!rc && key.algorithm != FL_HKS_ALG_ECC) {
            rc = TEEC_ERROR_NOT_SUPPORTED;
        } else if (!rc) {
            rc = fl_hks_attest(&key, &params, &op->params[1].tmpref);
        }
        fl_hks_clear(&key, sizeof key);
        break;
    }
    case FL_HUKS_GET_KEY_PROPERTIES:
    case FL_HUKS_UPGRADE_KEY: {
        struct fl_hks_blob key_blob;
        struct fl_hks_blob *param_blob;
        if (cmd == FL_HUKS_GET_KEY_PROPERTIES) {
            rc = fl_hks_wrapper(op, &wrapper, blobs, 2);
            param_blob = &blobs[0];
            key_blob = blobs[1];
        } else {
            key_blob = (struct fl_hks_blob){(uint32_t)op->params[0].tmpref.size,
                                            op->params[0].tmpref.buffer};
            param_blob = &(struct fl_hks_blob){(uint32_t)op->params[1].tmpref.size,
                                               op->params[1].tmpref.buffer};
        }
        if (!rc)
            rc = fl_hks_decode(param_blob, &params);
        struct fl_hks_key key = {0};
        if (!rc)
            rc = fl_hks_open(&key_blob, &key);
        if (!rc)
            rc = fl_hks_validate_key_query(&key, &params);
        if (!rc && cmd == FL_HUKS_UPGRADE_KEY)
            rc = fl_hks_seal(&key, &op->params[2].tmpref);
        fl_hks_clear(&key, sizeof key);
        break;
    }
    case FL_HUKS_DELETE_KEY: {
        struct fl_hks_blob key_blob = {(uint32_t)op->params[0].tmpref.size, op->params[0].tmpref.buffer};
        struct fl_hks_key key = {0};
        rc = fl_hks_open(&key_blob, &key);
        fl_hks_clear(&key, sizeof key);
        break;
    }
    case FL_HUKS_WRAP_KEY:
    case FL_HUKS_UNWRAP_KEY:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 3);
        if (!rc && blobs[0].size)
            rc = TEEC_ERROR_BAD_PARAMETERS;
        if (!rc)
            rc = fl_hks_decode(&blobs[cmd == FL_HUKS_WRAP_KEY ? 2 : 1], &params);
        if (!rc && cmd == FL_HUKS_WRAP_KEY)
            rc = fl_hks_wrap_key(&blobs[1], &params, &op->params[1].tmpref);
        else if (!rc)
            rc = fl_hks_unwrap_key(&blobs[2], &params, &op->params[1].tmpref);
        break;
    case FL_HUKS_WRAP_DATA:
    case FL_HUKS_UNWRAP_DATA:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 3);
        if (!rc)
            rc = fl_hks_decode(&blobs[0], &params);
        if (!rc)
            rc = fl_hks_decode(&blobs[1], &extra);
        if (!rc)
            rc = fl_hks_wrap_data(&blobs[0], &blobs[1], &blobs[2],
                                  &op->params[1].tmpref, cmd == FL_HUKS_WRAP_DATA);
        break;
    case FL_HUKS_ENCRYPT:
    case FL_HUKS_DECRYPT:
    case FL_HUKS_SIGN:
    case FL_HUKS_MAC:
    case FL_HUKS_VERIFY: {
        struct fl_hks_blob key_blob = {(uint32_t)op->params[0].tmpref.size, op->params[0].tmpref.buffer};
        struct fl_hks_blob param_blob = {(uint32_t)op->params[1].tmpref.size, op->params[1].tmpref.buffer};
        struct fl_hks_blob data = {(uint32_t)op->params[2].tmpref.size, op->params[2].tmpref.buffer};
        rc = fl_hks_decode(&param_blob, &params);
        if (!rc && (cmd == FL_HUKS_ENCRYPT || cmd == FL_HUKS_DECRYPT))
            rc = fl_hks_cipher(&key_blob, &params, &data, &op->params[3].tmpref,
                               cmd == FL_HUKS_ENCRYPT);
        else if (!rc && cmd == FL_HUKS_SIGN)
            rc = fl_hks_sign_verify(&key_blob, &params, &data, NULL,
                                    &op->params[3].tmpref, true);
        else if (!rc && cmd == FL_HUKS_VERIFY) {
            struct fl_hks_blob signature = {(uint32_t)op->params[3].tmpref.size,
                                            op->params[3].tmpref.buffer};
            rc = fl_hks_sign_verify(&key_blob, &params, &data, &signature, NULL, false);
        } else if (!rc)
            rc = fl_hks_mac(&key_blob, &params, &data, &op->params[3].tmpref);
        break;
    }
    case FL_HUKS_AGREE_KEY: {
        struct fl_hks_blob param_blob = {(uint32_t)op->params[0].tmpref.size, op->params[0].tmpref.buffer};
        struct fl_hks_blob private_key = {(uint32_t)op->params[1].tmpref.size, op->params[1].tmpref.buffer};
        struct fl_hks_blob peer = {(uint32_t)op->params[2].tmpref.size, op->params[2].tmpref.buffer};
        rc = fl_hks_decode(&param_blob, &params);
        if (!rc)
            rc = fl_hks_agree(&params, &private_key, &peer, &op->params[3].tmpref);
        break;
    }
    case FL_HUKS_DERIVE_KEY: {
        struct fl_hks_blob param_blob = {(uint32_t)op->params[0].tmpref.size, op->params[0].tmpref.buffer};
        struct fl_hks_blob key_blob = {(uint32_t)op->params[1].tmpref.size, op->params[1].tmpref.buffer};
        rc = fl_hks_decode(&param_blob, &params);
        if (!rc)
            rc = fl_hks_derive(&params, &key_blob, &op->params[2].tmpref);
        break;
    }
    case FL_HUKS_UPGRADE_DATA: {
        struct fl_hks_blob first = {(uint32_t)op->params[0].tmpref.size, op->params[0].tmpref.buffer};
        struct fl_hks_blob second = {(uint32_t)op->params[1].tmpref.size, op->params[1].tmpref.buffer};
        struct fl_hks_blob input = {(uint32_t)op->params[2].tmpref.size, op->params[2].tmpref.buffer};
        rc = fl_hks_decode(&first, &params);
        if (!rc)
            rc = fl_hks_decode(&second, &extra);
        if (!rc)
            rc = fl_hks_upgrade_data(&first, &second, &input, &op->params[3].tmpref);
        break;
    }
    case FL_HUKS_ENCAPSULATE:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 2);
        if (!rc)
            rc = fl_hks_decode(&blobs[0], &params);
        if (!rc)
            rc = fl_hks_encapsulate(blobs, &op->params[1].tmpref, &op->params[2].tmpref);
        break;
    case FL_HUKS_DECAPSULATE:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 3);
        if (!rc)
            rc = fl_hks_decode(&blobs[0], &params);
        if (!rc)
            rc = fl_hks_decapsulate(blobs, &op->params[1].tmpref);
        break;
    case FL_HUKS_MIGRATE_KEY:
        rc = fl_hks_decode(&(struct fl_hks_blob){(uint32_t)op->params[0].tmpref.size,
                                                op->params[0].tmpref.buffer}, &params);
        if (!rc)
            rc = fl_hks_migrate(&params, &op->params[1].tmpref);
        break;
    case FL_HUKS_BATCH_UNWRAP_KEY:
        rc = fl_hks_wrapper(op, &wrapper, blobs, 4);
        if (!rc)
            rc = fl_hks_decode(&blobs[1], &params);
        if (!rc)
            rc = fl_hks_batch_unwrap(blobs, &params, &op->params[1].tmpref);
        break;
    default:
        rc = TEEC_ERROR_NOT_SUPPORTED;
        break;
    }
    fl_hks_paramset_clear(&extra);
    fl_hks_paramset_clear(&params);
    fl_hks_paramset_clear(&wrapper);
    return rc;
}

static void fl_huks_close(struct session *session) {
    const struct fl_huks_provider *provider = fl_hks_provider();
    if (provider->close)
        provider->close(provider->ctx, session);
    fl_hks_close_operations(session);
}
