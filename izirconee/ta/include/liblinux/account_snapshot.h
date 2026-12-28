// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stdatomic.h>
// Supervisor-only boot state. A valid role never has an all-zero encoding.
// A writer that dies before publication leaves a closed (busy) store.
struct fl_account_snapshot {
    _Atomic uint32_t publication;
    uint8_t role[10737];
};
struct fl_account_snapshot *fl_account_snapshot_get(void);
