// SPDX-License-Identifier: GPL-2.0-only
#include "account_ta.h"
#include <errno.h>
#include <string.h>

static struct fl_account_auth provider;
static int running;
static TEEC_Result result(int rc) {
    if (rc > 0)
        return (TEEC_Result)rc;
    switch (rc) {
    case 0: return TEEC_SUCCESS;
    case -ENOENT: return FL_ACCOUNT_MISSING;
    case -EEXIST: return TEEC_ERROR_ACCESS_CONFLICT;
    case -EACCES: return TEEC_ERROR_ACCESS_DENIED;
    case -ENODATA: return TEEC_ERROR_BAD_STATE;
    case -ENOMEM: return TEEC_ERROR_OUT_OF_MEMORY;
    case -EINVAL: case -ERANGE: return TEEC_ERROR_BAD_PARAMETERS;
    case -EIO: case -ENOSPC: return TEEC_ERROR_GENERIC;
    default: return TEEC_ERROR_GENERIC;
    }
}
int fl_account_ta_start(const struct fl_account_auth *callbacks) {
    if (running || !callbacks)
        return -EINVAL;
    provider = *callbacks;
    int rc = fl_account_auth_init(&provider);
    if (rc) {
        fl_account_auth_wipe(&provider, sizeof provider);
        return rc;
    }
    running = 1;
    return 0;
}
static int memref(const TEEC_Operation *op, unsigned index, size_t size, int exact) {
    TEEC_TempMemoryReference ref = op->params[index].tmpref;
    return (exact ? ref.size == size : ref.size <= size) && (ref.buffer || !ref.size);
}
TEEC_Result fl_account_ta_dispatch(uint32_t command, TEEC_Operation *op) {
    if (!running || !op)
        return TEEC_ERROR_BAD_STATE;
    if (command == FL_ACCOUNT_GET) {
        if (op->paramTypes != 0x21 || op->params[0].value.b)
            return TEEC_ERROR_BAD_PARAMETERS;
        uint32_t role = 0;
        TEEC_Result rc = result(fl_account_auth_get(&provider, op->params[0].value.a, &role));
        if (!rc)
            op->params[1].value = (TEEC_Value){role, 0};
        return rc;
    }
    if (command == FL_ACCOUNT_MIGRATE) {
        if (op->paramTypes != 0x55)
            return TEEC_ERROR_BAD_PARAMETERS;
        TEEC_TempMemoryReference ids = op->params[0].tmpref, roles = op->params[1].tmpref;
        if (!ids.buffer || !roles.buffer || !ids.size || ids.size != roles.size ||
            ids.size % 4 || ids.size / 4 > FL_ACCOUNT_AUTH_MAX_ID)
            return TEEC_ERROR_BAD_PARAMETERS;
        return result(fl_account_auth_migrate(&provider, ids.buffer, roles.buffer, ids.size));
    }
    if (command == FL_ACCOUNT_APPLY) {
        if (op->paramTypes != 0x65 || !memref(op, 0, sizeof(struct fl_account_apply), 1) ||
            !memref(op, 1, sizeof(struct fl_account_apply_result), 1))
            return TEEC_ERROR_BAD_PARAMETERS;
        return result(fl_account_auth_apply(&provider, op->params[0].tmpref.buffer,
                                            op->params[1].tmpref.buffer));
    }
    if (command == FL_ACCOUNT_VERIFY) {
        if (op->paramTypes != 0x655 ||
            !memref(op, 0, FL_ACCOUNT_USER_TOKEN_MAX, 0) ||
            !memref(op, 1, sizeof(struct fl_account_verify_param), 1) ||
            !memref(op, 2, sizeof(struct fl_account_verify_result), 1))
            return TEEC_ERROR_BAD_PARAMETERS;
        return result(fl_account_auth_verify(&provider, op->params[0].tmpref.buffer,
                                             op->params[0].tmpref.size,
                                             op->params[1].tmpref.buffer,
                                             op->params[2].tmpref.buffer));
    }
    if (command == FL_ACCOUNT_SET) {
        if (op->paramTypes != 0x5511 ||
            !memref(op, 2, FL_ACCOUNT_USER_TOKEN_MAX, 0) ||
            !memref(op, 3, FL_ACCOUNT_AUTH_TOKEN_MAX, 0) || op->params[1].value.b)
            return TEEC_ERROR_BAD_PARAMETERS;
        return result(fl_account_auth_set(&provider, op->params[0].value.a, op->params[0].value.b,
                                          op->params[1].value.a,
                                          op->params[2].tmpref.buffer, op->params[2].tmpref.size,
                                          op->params[3].tmpref.buffer, op->params[3].tmpref.size));
    }
    if (command == FL_ACCOUNT_DELETE) {
        if (op->paramTypes != 0x51 || op->params[0].value.b ||
            !memref(op, 1, FL_ACCOUNT_USER_TOKEN_MAX, 0))
            return TEEC_ERROR_BAD_PARAMETERS;
        return result(fl_account_auth_delete(&provider, op->params[0].value.a,
                                             op->params[1].tmpref.buffer,
                                             op->params[1].tmpref.size));
    }
    return TEEC_ERROR_NOT_SUPPORTED;
}
void fl_account_ta_stop(void) {
    fl_account_auth_close(&provider);
    running = 0;
}
