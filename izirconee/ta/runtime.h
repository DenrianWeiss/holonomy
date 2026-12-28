// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"

// Capabilities assigned by the channel owner, never decoded from request bytes.
enum iz_ta_role {
    IZ_ROLE_TEST = 1u, IZ_ROLE_HUKS = 2u, IZ_ROLE_ACCOUNT = 4u,
    IZ_ROLE_PIN = 8u, IZ_ROLE_IAM = 16u, IZ_ROLE_COMPANION = 32u,
    IZ_ROLE_COMMERCIAL = 64u
};
TEEC_Result iz_ta_open(TEEC_Context *, TEEC_Session *, const TEEC_UUID *, unsigned roles,
                       uint32_t login, TEEC_Operation *, uint32_t *origin);
// Caller holds an exclusive session reference and owns operation buffers until return.
TEEC_Result iz_ta_invoke(TEEC_Session *, uint32_t, TEEC_Operation *, uint32_t *origin);
