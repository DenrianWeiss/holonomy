// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"
#include "huks/provider.h"

extern const TEEC_UUID fl_huks_uuid, fl_account_uuid, fl_companion_uuid;
bool fl_huks_local_generation_ready(void);
// Only for a reserved TC session with private arguments and a warmed provider.
TEEC_Result fl_huks_local_generate(TEEC_Session *, TEEC_Operation *, uint32_t *);
enum fl_service_kind { FL_NO_SERVICE, FL_HUKS, FL_ACCOUNT, FL_COMPANION };
enum {
    FL_HUKS_GENERATE_KEY = 1, FL_HUKS_INIT, FL_HUKS_UPDATE, FL_HUKS_UPDATE_NO_OUTPUT,
    FL_HUKS_FINISH, FL_HUKS_FINISH_NO_OUTPUT, FL_HUKS_ABORT, FL_HUKS_ATTEST_KEY,
    FL_HUKS_EXPORT_PUBLIC_KEY, FL_HUKS_IMPORT_KEY, FL_HUKS_GET_KEY_PROPERTIES,
    FL_HUKS_IMPORT_WRAPPED_KEY, FL_HUKS_ENCRYPT, FL_HUKS_DECRYPT, FL_HUKS_SIGN,
    FL_HUKS_VERIFY, FL_HUKS_AGREE_KEY, FL_HUKS_DERIVE_KEY, FL_HUKS_MAC,
    FL_HUKS_RANDOM, FL_HUKS_UPGRADE_KEY, FL_HUKS_WRAP_KEY, FL_HUKS_UNWRAP_KEY,
    FL_HUKS_WRAP_DATA, FL_HUKS_UNWRAP_DATA, FL_HUKS_MIGRATE_KEY, FL_HUKS_DELETE_KEY,
    FL_HUKS_UPGRADE_DATA, FL_HUKS_BATCH_UNWRAP_KEY,
    FL_HUKS_DFX_INFO = 40, FL_HUKS_ENCAPSULATE = 41, FL_HUKS_DECAPSULATE,
    FL_ACCOUNT_SET = 0x10001, FL_ACCOUNT_DELETE, FL_ACCOUNT_GET, FL_ACCOUNT_MIGRATE,
    FL_ACCOUNT_APPLY = 0x20001, FL_ACCOUNT_VERIFY, FL_ACCOUNT_TIME,
    FL_COMPANION_INIT = 1, FL_COMPANION_SET_ACTIVE = 3, FL_COMPANION_LIST = 1002,
    FL_COMPANION_BINDINGS = 2000, FL_CUSTOM_INIT = 5000, FL_CUSTOM_TEMPLATES = 5011,
    FL_COMPANION_BEGIN_CHECK = 1003, FL_COMPANION_END_CHECK = 1004,
    FL_COMPANION_HOST_GET_INIT = 1006, FL_COMPANION_HOST_BEGIN_ADD = 1007,
    FL_COMPANION_HOST_END_ADD = 1008, FL_COMPANION_CANCEL_ADD = 1009,
    FL_COMPANION_HOST_PRE_ISSUE = 1011, FL_COMPANION_HOST_BEGIN_ISSUE = 1012,
    FL_COMPANION_HOST_END_ISSUE = 1013, FL_COMPANION_CANCEL_ISSUE = 1014,
    FL_COMPANION_HOST_BEGIN_AUTH = 1015, FL_COMPANION_HOST_END_AUTH = 1016,
    FL_COMPANION_PROCESS_CHECK = 2001, FL_COMPANION_COMP_BEGIN_ADD = 2002,
    FL_COMPANION_COMP_BEGIN_BINDING = 2003, FL_COMPANION_COMP_END_BINDING = 2004,
    FL_COMPANION_COMP_CANCEL_BINDING = 2005, FL_COMPANION_COMP_PRE_ISSUE = 2006,
    FL_COMPANION_COMP_PROCESS_ISSUE = 2007, FL_COMPANION_COMP_CANCEL_ISSUE = 2008,
    FL_COMPANION_COMP_PROCESS_AUTH = 2009,
    FL_COMPANION_TYPES = 0x6565, FL_COMPANION_EVENTS = 7704,
    FL_ACCOUNT_MAX_ID = 10736, // OH os_account_constants.h
    FL_ACCOUNT_MISSING = 0x10000001,
    FL_SERVICE_MAX_BYTES = 5u << 20
};
struct fl_grant_time { int32_t effective, remaining; };
struct fl_huks_command {
    uint32_t cmd, types;
    uint8_t output_mask, size_mask;
};
static inline const struct fl_huks_command *fl_huks_command(uint32_t cmd) {
    static const struct fl_huks_command commands[] = {
        {1, 0x65, 0, 0}, {2, 0x665, 0, 0}, {3, 0x65, 0, 0}, {4, 0x5, 0, 0},
        {5, 0x65, 0, 0}, {6, 0x5, 0, 0}, {7, 0x5, 0, 0}, {8, 0x65, 0, 0},
        {9, 0x65, 0, 0}, {10, 0x65, 0, 0}, {11, 0x5, 0, 0}, {12, 0x65, 0, 0},
        {13, 0x6555, 8, 8}, {14, 0x6555, 8, 8}, {15, 0x6555, 8, 8},
        {16, 0x5555, 0, 0}, {17, 0x6555, 8, 8}, {18, 0x655, 4, 4},
        {19, 0x6555, 8, 8}, {20, 0x6, 0, 0}, {21, 0x655, 4, 4},
        {22, 0x65, 0, 0}, {23, 0x65, 0, 0}, {24, 0x65, 0, 0},
        {25, 0x65, 0, 0}, {26, 0x65, 0, 0}, {27, 0x5, 0, 0},
        {28, 0x6555, 8, 8}, {29, 0x65, 0, 0}, {FL_HUKS_DFX_INFO, 0x65, 0, 0}, {41, 0x665, 0, 0},
        {42, 0x65, 0, 0},
    };
    for (size_t i = 0; i < sizeof commands / sizeof *commands; ++i)
        if (commands[i].cmd == cmd)
            return commands + i;
    return NULL;
}

TEEC_Result fl_service_open(TEEC_Context *, TEEC_Session *, enum fl_service_kind,
                            TEEC_Operation *, uint32_t *);
// libcompaniondeviceauthservice.z.so invokes all commands through the same
// four-parameter transport at 0xdec9c. Unsupported names return false before
// the transport copies caller payload.
static inline bool fl_companion_command(uint32_t cmd) {
    switch (cmd) {
    case FL_COMPANION_INIT: case FL_COMPANION_SET_ACTIVE: case FL_CUSTOM_INIT:
    case FL_COMPANION_LIST: case FL_COMPANION_BINDINGS:
    case FL_COMPANION_BEGIN_CHECK: case FL_COMPANION_END_CHECK:
    case FL_COMPANION_HOST_GET_INIT: case FL_COMPANION_HOST_BEGIN_ADD:
    case FL_COMPANION_HOST_END_ADD: case FL_COMPANION_CANCEL_ADD:
    case FL_COMPANION_HOST_PRE_ISSUE: case FL_COMPANION_HOST_BEGIN_ISSUE:
    case FL_COMPANION_HOST_END_ISSUE: case FL_COMPANION_CANCEL_ISSUE:
    case FL_COMPANION_HOST_BEGIN_AUTH: case FL_COMPANION_HOST_END_AUTH:
    case FL_COMPANION_PROCESS_CHECK: case FL_COMPANION_COMP_BEGIN_ADD:
    case FL_COMPANION_COMP_BEGIN_BINDING: case FL_COMPANION_COMP_END_BINDING:
    case FL_COMPANION_COMP_CANCEL_BINDING: case FL_COMPANION_COMP_PRE_ISSUE:
    case FL_COMPANION_COMP_PROCESS_ISSUE: case FL_COMPANION_COMP_CANCEL_ISSUE:
    case FL_COMPANION_COMP_PROCESS_AUTH:
        return true;
    default:
        return false;
    }
}
