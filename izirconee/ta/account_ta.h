// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "account_auth.h"
#include "service_ta.h"

int fl_account_ta_start(const struct fl_account_auth *provider);
TEEC_Result fl_account_ta_dispatch(uint32_t command, TEEC_Operation *operation);
void fl_account_ta_stop(void);
