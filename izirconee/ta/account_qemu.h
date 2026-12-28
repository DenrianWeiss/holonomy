// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "account_ta.h"

// QEMU software provider. A physical board installs its own secure storage,
// random source, monotonic clock and enterprise/IAM validators instead.
void fl_account_qemu_provider(struct fl_account_auth *provider, void *context);
void fl_account_qemu_install(const struct fl_account_auth *callbacks);
TEEC_Result fl_account_qemu_dispatch(uint32_t command, TEEC_Operation *operation);
void fl_account_qemu_stop(void);
