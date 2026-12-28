// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "vendor/teek_client_type.h"

_Static_assert(sizeof(TEEC_Context) == 32 && offsetof(TEEC_Context, ta_path) == 8 &&
               sizeof(TEEC_Session) == 32 && offsetof(TEEC_Session, context) == 24 &&
               sizeof(TEEC_UUID) == 16 && sizeof(TEEC_Parameter) == 16 &&
               sizeof(TEEC_Operation) == 88 && offsetof(TEEC_Operation, params) == 8 &&
               offsetof(TEEC_Operation, cancel_flag) == 80, "Huawei ARM64 TEEK ABI");

TEEC_Result TEEK_InitializeContext(const char *, TEEC_Context *);
void TEEK_FinalizeContext(TEEC_Context *);
TEEC_Result TEEK_OpenSession(TEEC_Context *, TEEC_Session *, const TEEC_UUID *,
                             uint32_t, const void *, TEEC_Operation *, uint32_t *);
void TEEK_CloseSession(TEEC_Session *);
TEEC_Result TEEK_InvokeCommand(TEEC_Session *, uint32_t, TEEC_Operation *, uint32_t *);

// Install once from the supervisor before starting liblinux. No runtime fallback.
struct fl_tee_backend {
    __typeof__(&TEEK_InitializeContext) init;
    __typeof__(&TEEK_FinalizeContext) fini;
    __typeof__(&TEEK_OpenSession) open;
    __typeof__(&TEEK_CloseSession) close;
    __typeof__(&TEEK_InvokeCommand) invoke;
};
int fl_tee_bind(const struct fl_tee_backend *);
int fl_tee_sim_start(void);
extern const TEEC_UUID fl_tee_test_uuid;
enum { FL_TEE_ECHO = 1, FL_TEE_WRITE, FL_TEE_READ, FL_TEE_CLEAR };
// Test UUID only. First temporary input is a uint32_t slot number.
enum { FL_TEE_PUT = 5, FL_TEE_GET, FL_TEE_DELETE, FL_TEE_SLOTS = 8 };

// Huawei tzdriver/teek_client_api.h also exposes lower-case kernel entry points.
uint32_t teek_initialize_context(const char *, struct teec_context *);
void teek_finalize_context(struct teec_context *);
uint32_t teek_open_session(struct teec_context *, struct teec_session *,
                           const struct teec_uuid *, uint32_t, const void *,
                           const struct teec_operation *, uint32_t *);
void teek_close_session(struct teec_session *);
uint32_t teek_invoke_command(struct teec_session *, uint32_t, struct teec_operation *, uint32_t *);
