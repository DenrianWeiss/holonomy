// SPDX-License-Identifier: GPL-2.0-only
#include "tee.h"
#include <stdatomic.h>

static struct fl_tee_backend backend;
static atomic_uint state;
int fl_tee_bind(const struct fl_tee_backend *b) {
    if (!b || !b->init || !b->fini || !b->open || !b->close || !b->invoke)
        return -22;
    unsigned empty = 0;
    if (!atomic_compare_exchange_strong(&state, &empty, 1))
        return -16;
    backend = *b;
    atomic_store(&state, 2);
    return 0;
}

static TEEC_Result disconnected(uint32_t *origin) {
    if (origin)
        *origin = TEEC_ORIGIN_COMMS;
    return TEEC_ERROR_COMMUNICATION;
}
TEEC_Result TEEK_InitializeContext(const char *name, TEEC_Context *ctx) {
    return atomic_load(&state) == 2 ? backend.init(name, ctx) : disconnected(NULL);
}
void TEEK_FinalizeContext(TEEC_Context *ctx) {
    if (atomic_load(&state) == 2)
        backend.fini(ctx);
}
TEEC_Result TEEK_OpenSession(TEEC_Context *ctx, TEEC_Session *s, const TEEC_UUID *id,
                             uint32_t method, const void *data, TEEC_Operation *op, uint32_t *origin) {
    return atomic_load(&state) == 2 ? backend.open(ctx, s, id, method, data, op, origin)
                                    : disconnected(origin);
}
void TEEK_CloseSession(TEEC_Session *s) {
    if (atomic_load(&state) == 2)
        backend.close(s);
}
TEEC_Result TEEK_InvokeCommand(TEEC_Session *s, uint32_t cmd, TEEC_Operation *op, uint32_t *origin) {
    return atomic_load(&state) == 2 ? backend.invoke(s, cmd, op, origin) : disconnected(origin);
}

// teec_operation and TEEC_Operation use different field names and C types.
// Convert the envelope rather than aliasing the two caller-owned objects.
static TEEC_Operation convert(const struct teec_operation *op) {
    TEEC_Operation out = {.started = op->started, .paramTypes = op->paramtypes,
                          .session = op->session, .cancel_flag = op->cancel_flag};
    for (unsigned i = 0; i < 4; ++i)
        out.params[i] = op->params[i];
    return out;
}
uint32_t teek_initialize_context(const char *name, struct teec_context *ctx) {
    return TEEK_InitializeContext(name, ctx);
}
void teek_finalize_context(struct teec_context *ctx) {
    TEEK_FinalizeContext(ctx);
}
uint32_t teek_open_session(struct teec_context *ctx, struct teec_session *s,
                           const struct teec_uuid *id, uint32_t method, const void *data,
                           const struct teec_operation *op, uint32_t *origin) {
    TEEC_Operation local;
    if (op)
        local = convert(op);
    return TEEK_OpenSession(ctx, s, id, method, data, op ? &local : NULL, origin);
}
void teek_close_session(struct teec_session *s) {
    TEEK_CloseSession(s);
}
uint32_t teek_invoke_command(struct teec_session *s, uint32_t cmd, struct teec_operation *op,
                             uint32_t *origin) {
    TEEC_Operation local;
    if (op)
        local = convert(op);
    uint32_t rc = TEEK_InvokeCommand(s, cmd, op ? &local : NULL, origin);
    if (op && (rc == TEEC_SUCCESS || rc == TEEC_ERROR_SHORT_BUFFER))
        for (unsigned i = 0; i < 4; ++i)
            op->params[i] = local.params[i];
    return rc;
}
