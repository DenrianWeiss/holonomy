// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"

// Image libuserauthservice.z.so 0x6c4f0 and 0x7df88..0x7dfa0.
// Only local engine bootstrap and read-only empty lists. No authentication.
extern const TEEC_UUID fl_iam_uuid;
enum {
    FL_IAM_INIT = 1,
    FL_IAM_ADD_EXECUTOR = 2, FL_IAM_GET_CREDENTIAL = 9, FL_IAM_GET_USER = 10,
    FL_IAM_AVAILABLE = 15, FL_IAM_GET_ALL_EXT_USERS = 20, FL_IAM_ENROLLED = 21,
    FL_IAM_GET_CREDENTIAL_BY_ID = 29,
    FL_IAM_INIT_TYPES = 0x665, // temporary input, output, event output
    FL_IAM_ID_SIZE = 64,
    FL_IAM_EMPTY_SIZE = 1,
    FL_IAM_EVENT_SIZE = 6896
};
// Image calls at 0x76014 and 0x777ac. The counts decoded at 0x85348
// and 0x87738 are at byte 2560 and 6144 respectively. No entries exist.
// UserIAM ResultCode in interfaces/inner_api/iam_common_defines.h.
// Nonzero is an application refusal in the event record, separate from
// success or failure of the underlying TEEC transport.
enum { FL_IAM_NOT_ENROLLED = 10, FL_IAM_NO_HARDWARE = 12 };
struct fl_iam_operation { uint32_t cmd, sizes[3], status; };
static inline const struct fl_iam_operation *fl_iam_operation(uint32_t cmd) {
    static const struct fl_iam_operation calls[] = {
        {FL_IAM_INIT, {FL_IAM_ID_SIZE, FL_IAM_EMPTY_SIZE, FL_IAM_EVENT_SIZE}, 0},
        {FL_IAM_GET_CREDENTIAL, {8, 2568, FL_IAM_EVENT_SIZE}, 0},
        {FL_IAM_GET_ALL_EXT_USERS, {1, 6152, FL_IAM_EVENT_SIZE}, 0},
        {FL_IAM_ADD_EXECUTOR, {1148, 1648, FL_IAM_EVENT_SIZE}, FL_IAM_NO_HARDWARE},
        {FL_IAM_AVAILABLE, {12, 1, FL_IAM_EVENT_SIZE}, FL_IAM_NO_HARDWARE},
        {FL_IAM_GET_USER, {4, 184, FL_IAM_EVENT_SIZE}, FL_IAM_NOT_ENROLLED},
        {FL_IAM_ENROLLED, {8, 16, FL_IAM_EVENT_SIZE}, FL_IAM_NOT_ENROLLED},
        {FL_IAM_GET_CREDENTIAL_BY_ID, {8, 64, FL_IAM_EVENT_SIZE}, FL_IAM_NOT_ENROLLED},
    };
    for (size_t i = 0; i < sizeof calls / sizeof *calls; ++i)
        if (calls[i].cmd == cmd)
            return &calls[i];
    return NULL;
}
TEEC_Result fl_iam_sim_open(TEEC_Context *, TEEC_Session *, TEEC_Operation *, uint32_t *);
