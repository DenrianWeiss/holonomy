// SPDX-License-Identifier: GPL-2.0-only
#include "params.h"
#include <stdlib.h>
#include <string.h>

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static uint64_t get64(const uint8_t *p) {
    return (uint64_t)get32(p) | (uint64_t)get32(p + 4) << 32;
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put64(uint8_t *p, uint64_t v) {
    put32(p, (uint32_t)v);
    put32(p + 4, (uint32_t)(v >> 32));
}

TEEC_Result fl_hks_paramset_decode(const void *wire, size_t available, bool exact,
                                   unsigned depth, struct fl_hks_paramset *out) {
    if (!out || depth > FL_HKS_MAX_DEPTH || !wire || available > FL_HKS_MAX_PARAM_SET ||
        available < 8 || available > UINT32_MAX)
        return TEEC_ERROR_BAD_PARAMETERS;
    struct fl_hks_paramset decoded = {0};
    const uint8_t *base = wire;
    uint32_t size = get32(base), count = get32(base + 4);
    if (size < 8 || size > available || (exact && size != available) ||
        count > (size - 8) / 24)
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t descriptors = 8 + (size_t)count * 24;
    struct fl_hks_param *params = count ? calloc(count, sizeof *params) : NULL;
    if (count && !params)
        return TEEC_ERROR_OUT_OF_MEMORY;
    size_t offset = descriptors;
    TEEC_Result rc = TEEC_ERROR_BAD_PARAMETERS;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *descriptor = base + 8 + (size_t)i * 24;
        struct fl_hks_param *param = params + i;
        param->tag = get32(descriptor);
        switch (fl_hks_tag_type(param->tag)) {
        case 1:
            param->int32_param = (int32_t)get32(descriptor + 8);
            break;
        case 2:
            param->uint32_param = get32(descriptor + 8);
            break;
        case 3:
            param->uint64_param = get64(descriptor + 8);
            break;
        case 4:
            if (descriptor[8] > 1)
                goto done;
            param->bool_param = descriptor[8] != 0;
            break;
        case 5: {
            uint32_t length = get32(descriptor + 8);
            if (length > size || offset > size - length)
                goto done;
            param->blob.size = length;
            param->blob.data = base + offset;
            offset += length;
            break;
        }
        default:
            goto done;
        }
    }
    if (offset != size)
        goto done;
    decoded.wire = base;
    decoded.wire_size = size;
    decoded.count = count;
    decoded.params = params;
    *out = decoded;
    params = NULL;
    rc = TEEC_SUCCESS;
done:
    free(params);
    return rc;
}

TEEC_Result fl_hks_paramset_nested(const struct fl_hks_param *param, unsigned depth,
                                   struct fl_hks_paramset *out) {
    if (!param || fl_hks_tag_type(param->tag) != 5)
        return TEEC_ERROR_BAD_PARAMETERS;
    return fl_hks_paramset_decode(param->blob.data, param->blob.size, true, depth + 1, out);
}

void fl_hks_paramset_clear(struct fl_hks_paramset *set) {
    if (!set)
        return;
    free(set->params);
    memset(set, 0, sizeof *set);
}

const struct fl_hks_param *fl_hks_find(const struct fl_hks_paramset *set, uint32_t tag) {
    if (!set)
        return NULL;
    for (uint32_t i = 0; i < set->count; ++i)
        if (set->params[i].tag == tag)
            return set->params + i;
    return NULL;
}

TEEC_Result fl_hks_find_unique(const struct fl_hks_paramset *set, uint32_t tag,
                               const struct fl_hks_param **param) {
    if (!set || !param)
        return TEEC_ERROR_BAD_PARAMETERS;
    *param = NULL;
    for (uint32_t i = 0; i < set->count; ++i) {
        if (set->params[i].tag != tag)
            continue;
        if (*param)
            return TEEC_ERROR_BAD_PARAMETERS;
        *param = set->params + i;
    }
    return TEEC_SUCCESS;
}

TEEC_Result fl_hks_wrapped_get(const struct fl_hks_paramset *set, unsigned index,
                               struct fl_hks_blob *blob, bool *is_null) {
    if (!set || index >= 5 || !blob)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t buffer_tag = FL_HKS_PARAM0_BUFFER + index;
    uint32_t null_tag = FL_HKS_PARAM0_NULL + index;
    const struct fl_hks_param *buffer = NULL, *null = NULL;
    TEEC_Result rc = fl_hks_find_unique(set, buffer_tag, &buffer);
    if (rc)
        return rc;
    rc = fl_hks_find_unique(set, null_tag, &null);
    if (rc)
        return rc;
    if (!!buffer == !!null)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (buffer) {
        *blob = buffer->blob;
    } else {
        if (null->blob.size != 1 || !null->blob.data || null->blob.data[0])
            return TEEC_ERROR_BAD_PARAMETERS;
        *blob = (struct fl_hks_blob){0};
    }
    if (is_null)
        *is_null = null != NULL;
    return TEEC_SUCCESS;
}

TEEC_Result fl_hks_paramset_encode(const struct fl_hks_param *params, uint32_t count,
                                   void *out, size_t *size) {
    if (!size || (count && !params) || count > (FL_HKS_MAX_PARAM_SET - 8) / 24)
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t needed = 8 + (size_t)count * 24, offset = needed;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t type = fl_hks_tag_type(params[i].tag);
        if (type < 1 || type > 5)
            return TEEC_ERROR_BAD_PARAMETERS;
        if (type == 5) {
            size_t length = params[i].blob.size;
            if ((length && !params[i].blob.data) || length > FL_HKS_MAX_PARAM_SET - offset)
                return TEEC_ERROR_BAD_PARAMETERS;
            offset += length;
        }
    }
    needed = offset;
    if (*size < needed) {
        *size = needed;
        return TEEC_ERROR_SHORT_BUFFER;
    }
    if (!out) {
        *size = needed;
        return needed ? TEEC_ERROR_BAD_PARAMETERS : TEEC_SUCCESS;
    }
    uint8_t *base = out;
    memset(base, 0, needed);
    put32(base, (uint32_t)needed);
    put32(base + 4, count);
    offset = 8 + (size_t)count * 24;
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t *descriptor = base + 8 + (size_t)i * 24;
        put32(descriptor, params[i].tag);
        switch (fl_hks_tag_type(params[i].tag)) {
        case 1:
            put32(descriptor + 8, (uint32_t)params[i].int32_param);
            break;
        case 2:
            put32(descriptor + 8, params[i].uint32_param);
            break;
        case 3:
            put64(descriptor + 8, params[i].uint64_param);
            break;
        case 4:
            descriptor[8] = params[i].bool_param;
            break;
        case 5:
            put32(descriptor + 8, params[i].blob.size);
            if (params[i].blob.size)
                memcpy(base + offset, params[i].blob.data, params[i].blob.size);
            offset += params[i].blob.size;
            break;
        }
    }
    *size = needed;
    return TEEC_SUCCESS;
}
