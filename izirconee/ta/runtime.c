// SPDX-License-Identifier: GPL-2.0-only
#include "runtime.h"
#include "service_ta.h"
#include "commercial_ta.h"
#include "iam_ta.h"
#include "pin_ta.h"
#include <string.h>

static unsigned required_role(const TEEC_UUID *id) {
    if (!memcmp(id, &fl_tee_test_uuid, sizeof *id)) return IZ_ROLE_TEST;
    if (!memcmp(id, &fl_huks_uuid, sizeof *id)) return IZ_ROLE_HUKS;
    if (!memcmp(id, &fl_account_uuid, sizeof *id)) return IZ_ROLE_ACCOUNT;
    if (!memcmp(id, &fl_pin_uuid, sizeof *id)) return IZ_ROLE_PIN;
    if (!memcmp(id, &fl_iam_uuid, sizeof *id)) return IZ_ROLE_IAM;
    if (!memcmp(id, &fl_companion_uuid, sizeof *id)) return IZ_ROLE_COMPANION;
    return fl_sim_commercial_kind(id) != FL_COMM_NONE ? IZ_ROLE_COMMERCIAL : 0;
}

TEEC_Result iz_ta_open(TEEC_Context *c, TEEC_Session *s, const TEEC_UUID *id, unsigned roles,
                       uint32_t login, TEEC_Operation *op, uint32_t *origin) {
    if (origin) *origin = TEEC_ORIGIN_API;
    if (!c || !s || !id) return TEEC_ERROR_BAD_PARAMETERS;
    unsigned role = required_role(id);
    if (!role) {
        if (origin) *origin = TEEC_ORIGIN_TEE;
        return TEEC_ERROR_ITEM_NOT_FOUND;
    }
    if (!(roles & role) || login != (role == IZ_ROLE_TEST ? TEEC_LOGIN_PUBLIC : TEEC_LOGIN_IDENTIFY))
        return TEEC_ERROR_ACCESS_DENIED;
    switch (role) {
    case IZ_ROLE_TEST:
    case IZ_ROLE_COMMERCIAL:
        return TEEK_OpenSession(c, s, id, login, NULL, op, origin);
    case IZ_ROLE_PIN: return fl_pin_sim_open(c, s, op, origin);
    case IZ_ROLE_IAM: return fl_iam_sim_open(c, s, op, origin);
    case IZ_ROLE_HUKS: return fl_service_open(c, s, FL_HUKS, op, origin);
    case IZ_ROLE_ACCOUNT: return fl_service_open(c, s, FL_ACCOUNT, op, origin);
    case IZ_ROLE_COMPANION: return fl_service_open(c, s, FL_COMPANION, op, origin);
    default: return TEEC_ERROR_ACCESS_DENIED;
    }
}

TEEC_Result iz_ta_invoke(TEEC_Session *s, uint32_t cmd, TEEC_Operation *op, uint32_t *origin) {
    if (cmd == FL_HUKS_GENERATE_KEY && s && op &&
        !memcmp(&s->service_id, &fl_huks_uuid, sizeof fl_huks_uuid) &&
        fl_huks_local_generation_ready())
        return fl_huks_local_generate(s, op, origin);
    return TEEK_InvokeCommand(s, cmd, op, origin);
}
