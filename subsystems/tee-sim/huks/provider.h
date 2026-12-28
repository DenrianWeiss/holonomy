// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "params.h"

struct fl_huks_provider {
    void *ctx;
    int (*random)(void *ctx, void *out, size_t size);
    int (*load)(void *ctx, const void *id, size_t id_size, void *out, size_t *size);
    int (*create)(void *ctx, const void *id, size_t id_size, const void *data, size_t size);
    TEEC_Result (*authorize)(void *ctx, uint32_t operation,
                             const struct fl_hks_paramset *key_policy,
                             const struct fl_hks_paramset *runtime);
    TEEC_Result (*attest)(void *ctx, const uint8_t public_key[65],
                          const struct fl_hks_paramset *params, TEEC_TempMemoryReference *out);
    TEEC_Result (*invoke)(void *ctx, void *session, uint32_t command,
                          TEEC_Operation *operation, uint32_t *origin);
    void (*close)(void *ctx, void *session);
};

void fl_huks_provider_install(const struct fl_huks_provider *provider);
const struct fl_huks_provider *fl_huks_software_provider(void);
