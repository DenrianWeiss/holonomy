// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "../tee.h"

#define FL_HKS_MAX_PARAM_SET (4u << 20)
#define FL_HKS_MAX_DEPTH 8
#define FL_HKS_PARAM0_BUFFER 0x50007531u
#define FL_HKS_PARAM0_NULL 0x50007540u

struct fl_hks_blob {
    uint32_t size;
    const uint8_t *data;
};

struct fl_hks_param {
    uint32_t tag;
    union {
        int32_t int32_param;
        uint32_t uint32_param;
        uint64_t uint64_param;
        bool bool_param;
        struct fl_hks_blob blob;
    };
};

struct fl_hks_paramset {
    const uint8_t *wire;
    uint32_t wire_size;
    uint32_t count;
    struct fl_hks_param *params;
};

static inline uint32_t fl_hks_tag_type(uint32_t tag) {
    return tag >> 28;
}

TEEC_Result fl_hks_paramset_decode(const void *wire, size_t available, bool exact,
                                   unsigned depth, struct fl_hks_paramset *out);
TEEC_Result fl_hks_paramset_nested(const struct fl_hks_param *param, unsigned depth,
                                   struct fl_hks_paramset *out);
void fl_hks_paramset_clear(struct fl_hks_paramset *set);
const struct fl_hks_param *fl_hks_find(const struct fl_hks_paramset *set, uint32_t tag);
TEEC_Result fl_hks_find_unique(const struct fl_hks_paramset *set, uint32_t tag,
                               const struct fl_hks_param **param);
TEEC_Result fl_hks_wrapped_get(const struct fl_hks_paramset *set, unsigned index,
                               struct fl_hks_blob *blob, bool *is_null);
TEEC_Result fl_hks_paramset_encode(const struct fl_hks_param *params, uint32_t count,
                                   void *out, size_t *size);
