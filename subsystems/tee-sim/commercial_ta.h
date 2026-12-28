// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"

enum fl_commercial_kind {
    FL_COMM_NONE = 0,
    FL_COMM_DHA,
    FL_COMM_AS,
    FL_COMM_DSTB,
    FL_COMM_SE_DIAG,
    FL_COMM_PRIVACY,
    FL_COMM_NONCE,
    FL_COMM_LOADED
};

enum fl_commercial_kind fl_sim_commercial_kind(const TEEC_UUID *id);
void fl_sim_register_loaded_uuid(const uint8_t uuid_le[16]);
void fl_sim_commercial_set_random(void (*draw)(void *, size_t));
