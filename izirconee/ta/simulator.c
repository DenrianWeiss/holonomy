// SPDX-License-Identifier: GPL-2.0-only
#include "tee.h"
#include "pin_ta.h"
#include "iam_ta.h"
#include "service_ta.h"
#include "commercial_ta.h"
#include <pthread.h>
#include <string.h>

const TEEC_UUID fl_tee_test_uuid = {0x7fe85623, 0x44bc, 0x42d2,
                                    {0x83,0x25,0xa2,0x11,0x99,0xc7,0x3f,0x51}};
const TEEC_UUID fl_pin_uuid = {0xebeed547, 0xcf6a, 0x4592,
                               {0xb0,0xf1,0x2a,0xe4,0xa8,0xcd,0x43,0xda}};
const TEEC_UUID fl_iam_uuid = {0xa3a7796f, 0xd071, 0x475b,
                               {0x91,0x8b,0x6e,0x0c,0x71,0x31,0x60,0x69}};
enum app_kind { TEST_APP, PIN_APP, IAM_APP, HUKS_APP, ACCOUNT_APP, COMPANION_APP, COMMERCIAL_APP };
static const TEEC_UUID *app_uuid(enum app_kind kind) {
    if (kind == HUKS_APP) return &fl_huks_uuid;
    if (kind == ACCOUNT_APP) return &fl_account_uuid;
    if (kind == COMPANION_APP) return &fl_companion_uuid;
    return kind == PIN_APP ? &fl_pin_uuid : kind == IAM_APP ? &fl_iam_uuid : &fl_tee_test_uuid;
}
struct session;
static TEEC_Result commercial_open_check(const TEEC_UUID *, uint32_t, const void *,
                                         TEEC_Operation *);
static void commercial_open_value(const TEEC_UUID *, TEEC_Operation *);
static TEEC_Result commercial_sim_dispatch(struct session *, uint32_t, TEEC_Operation *);
#ifdef IZ_INTEGRATED
enum { NCTX = 256, NSESSION = 512, LIMIT = 4096 };
#else
enum { NCTX = 16, NSESSION = 128, LIMIT = 4096 };
#endif
struct session {
    TEEC_Session *handle;
    TEEC_Context *parent;
    uint32_t id, length;
    enum app_kind kind;
    TEEC_UUID uuid;
    bool pin_initialized, iam_initialized, companion_initialized, custom_initialized;
    void *huks_ops;
    unsigned char bytes[LIMIT];
};
static void fl_huks_close(struct session *);
static TEEC_Context *contexts[NCTX];
// Volatile test objects belong to the context, independent of session lifetime.
static struct object {
    bool present;
    uint32_t length;
    unsigned char bytes[LIMIT];
} objects[NCTX][FL_TEE_SLOTS];
static struct session sessions[NSESSION];
static uint32_t serial;
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;

static TEEC_Result done(TEEC_Result result, uint32_t *origin, uint32_t source) {
    pthread_mutex_unlock(&guard);
    if (origin)
        *origin = source;
    return result;
}
static bool valid(TEEC_Context *c) {
    for (unsigned i = 0; i < NCTX; ++i)
        if (contexts[i] == c)
            return c && c->dev == &contexts[i];
    return false;
}
static TEEC_Result init(const char *name, TEEC_Context *c) {
    if (!c)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (name && *name)
        return TEEC_ERROR_ITEM_NOT_FOUND;
    pthread_mutex_lock(&guard);
    unsigned free_slot = NCTX;
    for (unsigned i = 0; i < NCTX; ++i) {
        if (contexts[i] == c)
            return done(TEEC_ERROR_BAD_STATE, NULL, 0);
        if (!contexts[i])
            free_slot = i;
    }
    if (free_slot == NCTX)
        return done(TEEC_ERROR_OUT_OF_MEMORY, NULL, 0);
    contexts[free_slot] = c;
    *c = (TEEC_Context){.dev = &contexts[free_slot]};
    c->shrd_mem_list.next = c->shrd_mem_list.prev = &c->shrd_mem_list;
    return done(TEEC_SUCCESS, NULL, 0);
}
static void fini(TEEC_Context *c) {
    if (!c)
        return;
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < NCTX; ++i) {
        if (contexts[i] != c)
            continue;
        // Don't dereference potentially expired caller session storage.
        for (unsigned j = 0; j < NSESSION; ++j)
            if (sessions[j].parent == c) {
                if (sessions[j].kind == HUKS_APP)
                    fl_huks_close(&sessions[j]);
                memset(&sessions[j], 0, sizeof sessions[j]);
            }
        memset(objects[i], 0, sizeof objects[i]);
        contexts[i] = NULL;
        *c = (TEEC_Context){0};
    }
    pthread_mutex_unlock(&guard);
}
static TEEC_Result allocate_session(TEEC_Context *c, TEEC_Session *s, const TEEC_UUID *id,
                                    uint32_t method, const void *data, TEEC_Operation *op,
                                    uint32_t *origin, enum app_kind kind) {
    pthread_mutex_lock(&guard);
    if (!c || !s || !id)
        return done(TEEC_ERROR_BAD_PARAMETERS, origin, TEEC_ORIGIN_API);
    if (!valid(c))
        return done(TEEC_ERROR_BAD_STATE, origin, TEEC_ORIGIN_API);
    uint32_t open_types = kind == ACCOUNT_APP || kind == COMPANION_APP ? 0 : TEEC_VALUE_OUTPUT;
    if (kind == COMMERCIAL_APP) {
        TEEC_Result checked = commercial_open_check(id, method, data, op);
        if (checked != TEEC_SUCCESS)
            return done(checked, origin, TEEC_ORIGIN_API);
    } else {
        // Never interpret an unrecognized TA's login buffers or load its image.
        if (memcmp(id, app_uuid(kind), sizeof *id) || c->ta_path)
            return done(TEEC_ERROR_ITEM_NOT_FOUND, origin, TEEC_ORIGIN_TEE);
        if (kind != TEST_APP && (!op || op->paramTypes != open_types))
            return done(TEEC_ERROR_BAD_PARAMETERS, origin, TEEC_ORIGIN_API);
        if (kind == TEST_APP && (method != TEEC_LOGIN_PUBLIC || data || (op && op->paramTypes)))
            return done(TEEC_ERROR_NOT_SUPPORTED, origin, TEEC_ORIGIN_API);
    }
    if (op && op->cancel_flag)
        return done(TEEC_ERROR_CANCEL, origin, TEEC_ORIGIN_API);
    struct session *slot = NULL;
    for (unsigned i = 0; i < NSESSION; ++i) {
        if (sessions[i].handle == s)
            return done(TEEC_ERROR_BAD_STATE, origin, TEEC_ORIGIN_API);
        if (!sessions[i].handle)
            slot = &sessions[i];
    }
    if (!slot || serial == UINT32_MAX)
        return done(TEEC_ERROR_OUT_OF_MEMORY, origin, TEEC_ORIGIN_TEE);
    slot->id = ++serial;
    slot->handle = s;
    slot->parent = c;
    slot->kind = kind;
    slot->uuid = *id;
    if (kind == COMMERCIAL_APP)
        commercial_open_value(id, op);
    // CA logs this word. Advertise no trusted hardware capabilities.
    else if (kind != TEST_APP && open_types)
        op->params[0].value = (TEEC_Value){0};
    *s = (TEEC_Session){.session_id = serial, .service_id = *id, .context = c};
    return done(TEEC_SUCCESS, origin, TEEC_ORIGIN_TEE);
}
// Only the TC path that pinned a session may let other sessions run.
// Direct TEEK callers and provider callbacks keep the ordinary guard.
static _Thread_local TEEC_Operation *private_generation;
TEEC_Result fl_huks_local_generate(TEEC_Session *s, TEEC_Operation *op, uint32_t *origin) {
    TEEC_Operation *saved = private_generation;
    private_generation = op;
    TEEC_Result result = TEEK_InvokeCommand(s, FL_HUKS_GENERATE_KEY, op, origin);
    private_generation = saved;
    return result;
}
#include "service-ta.inc"

// Only a warmed software provider can generate without calling back into
// the guest storage transport. Provider selection is fixed at startup.
bool fl_huks_local_generation_ready(void) {
    pthread_mutex_lock(&guard);
    bool ready = fl_hks_provider() == fl_huks_software_provider() && fl_hks_installation.ready;
    pthread_mutex_unlock(&guard);
    return ready;
}

static TEEC_Result open_session(TEEC_Context *c, TEEC_Session *s, const TEEC_UUID *id,
                                uint32_t method, const void *data, TEEC_Operation *op, uint32_t *origin) {
    if (fl_sim_commercial_kind(id) != FL_COMM_NONE)
        return allocate_session(c, s, id, method, data, op, origin, COMMERCIAL_APP);
    return allocate_session(c, s, id, method, data, op, origin, TEST_APP);
}
TEEC_Result fl_pin_sim_open(TEEC_Context *c, TEEC_Session *s, TEEC_Operation *op, uint32_t *origin) {
    return allocate_session(c, s, &fl_pin_uuid, TEEC_LOGIN_IDENTIFY, NULL, op, origin, PIN_APP);
}
TEEC_Result fl_iam_sim_open(TEEC_Context *c, TEEC_Session *s, TEEC_Operation *op, uint32_t *origin) {
    return allocate_session(c, s, &fl_iam_uuid, TEEC_LOGIN_IDENTIFY, NULL, op, origin, IAM_APP);
}
static struct session *lookup(TEEC_Session *s) {
    if (s)
        for (unsigned i = 0; i < NSESSION; ++i) {
            struct session *p = &sessions[i];
            if (p->handle == s && p->id == s->session_id && p->parent == s->context &&
                valid(p->parent) &&
                !memcmp(&p->uuid, &s->service_id, sizeof s->service_id))
                return p;
        }
    return NULL;
}
static void close_session(TEEC_Session *s) {
    pthread_mutex_lock(&guard);
    struct session *p = lookup(s);
    if (p) {
        if (p->kind == HUKS_APP)
            fl_huks_close(p);
        memset(p, 0, sizeof *p);
        *s = (TEEC_Session){0};
    }
    pthread_mutex_unlock(&guard);
}
static TEEC_Result output(TEEC_TempMemoryReference *out, const void *src, uint32_t length) {
    if (!out->buffer && out->size)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t capacity = out->size;
    out->size = length;
    if (capacity < length)
        return TEEC_ERROR_SHORT_BUFFER;
    if (length)
        memmove(out->buffer, src, length);
    return TEEC_SUCCESS;
}
// OpenHarmony drivers_peripheral pin_auth/hdi_service/adaptor/src/adaptor_algorithm.c
// uses raw Ed25519 public keys. These five simulator-only public fixtures
// were generated separately with OpenSSL genpkey -algorithm ED25519 piped
// to pkey -pubout -outform DER. No private keys were retained. ESL0 and
// ACL 0 only, never proof of possession, enrollment or authentication.
static const struct fl_pin_info pin_profiles[] = {
    {1, 1, 0, 0, {
        0xec,0xf2,0xb1,0x71,0x15,0x79,0x14,0x42,0x10,0xc3,0x58,0x78,0x70,0x4d,0x7f,0x01,
        0x06,0xc5,0x45,0xf6,0x0f,0x4b,0x6b,0x6a,0xd6,0xbf,0x1b,0x1d,0x27,0x0a,0xa6,0xe9,
    }},
    {1, 2, 0, 0, {
        0x05,0x58,0x23,0xa2,0x13,0xe2,0x03,0x83,0xf1,0x90,0x92,0x6f,0x87,0x21,0x5a,0xaa,
        0x29,0xfe,0xe6,0x1f,0x6c,0x51,0x78,0x77,0x3b,0x99,0x9f,0xdf,0x49,0xd1,0x53,0xcb,
    }},
    {1, 3, 0, 0, {
        0xe1,0x93,0x5a,0xa7,0x97,0xcd,0xfa,0x31,0xeb,0xb4,0x4f,0x1d,0x45,0xd6,0x08,0x2b,
        0x64,0xb7,0x23,0xd0,0x2b,0x3d,0x9f,0xcd,0xab,0x5b,0xf9,0x21,0x12,0x91,0x2d,0xe0,
    }},
    {8, 3, 0, 0, {
        0xe4,0x9f,0xf7,0x9f,0xde,0x42,0xb3,0x32,0xbe,0xb0,0x20,0x7b,0x49,0xe0,0x5f,0x2c,
        0x1b,0xf4,0xe2,0xc1,0x4f,0x1e,0x30,0x93,0xa5,0x6c,0x67,0x8f,0xbb,0xd7,0x36,0xae,
    }},
    {16, 3, 0, 0, {
        0x32,0x9e,0xbc,0x8a,0xf1,0xf1,0x98,0x53,0x39,0xb1,0xf7,0x8d,0xa8,0xb7,0x99,0x10,
        0x93,0x67,0xfe,0x36,0x14,0x80,0x76,0x22,0x8f,0xd9,0xe8,0x04,0xd5,0x76,0x82,0xe6,
    }},
};
static TEEC_Result pin_dispatch(struct session *p, uint32_t cmd, TEEC_Operation *op) {
    if (cmd == FL_PIN_INIT) {
        if (op && op->paramTypes)
            return TEEC_ERROR_BAD_PARAMETERS;
        p->pin_initialized = true;
        return TEEC_SUCCESS;
    }
    if (cmd != FL_PIN_GET_EXECUTOR && cmd != FL_PIN_GET_ALL_TA_EVENTS)
        return TEEC_ERROR_NOT_SUPPORTED;
    if (!p->pin_initialized)
        return TEEC_ERROR_BAD_STATE;
    if (cmd == FL_PIN_GET_ALL_TA_EVENTS) {
        if (!op || op->paramTypes != TEEC_MEMREF_TEMP_OUTPUT)
            return TEEC_ERROR_BAD_PARAMETERS;
        // ReportTaEvent accepts an empty batch. Discovery does not generate
        // trusted events. Never turn host diagnostics into TA records.
        return output(&op->params[0].tmpref, NULL, 0);
    }
    if (!op || op->paramTypes != TEEC_MEMREF_TEMP_INOUT)
        return TEEC_ERROR_BAD_PARAMETERS;
    TEEC_TempMemoryReference *io = &op->params[0].tmpref;
    if (io->size < sizeof(struct fl_pin_info)) {
        io->size = sizeof(struct fl_pin_info);
        return TEEC_ERROR_SHORT_BUFFER;
    }
    if (!io->buffer || io->size != sizeof(struct fl_pin_info))
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t selector[2];
    memcpy(selector, io->buffer, sizeof selector);
    for (unsigned i = 0; i < sizeof pin_profiles / sizeof pin_profiles[0]; ++i) {
        const struct fl_pin_info *info = &pin_profiles[i];
        if (info->auth_type == selector[0] && info->role == selector[1])
            return output(io, info, sizeof *info);
    }
    return TEEC_ERROR_ITEM_NOT_FOUND;
}
#include "commercial_ta.c"

static TEEC_Result dispatch(struct session *p, uint32_t cmd, TEEC_Operation *op) {
    if (p->kind == COMMERCIAL_APP)
        return commercial_sim_dispatch(p, cmd, op);
    if (p->kind == HUKS_APP)
        return huks_dispatch(p, cmd, op);
    if (p->kind == ACCOUNT_APP)
        return account_dispatch(cmd, op);
    if (p->kind == COMPANION_APP)
        return companion_dispatch(p, cmd, op);
    if (p->kind == PIN_APP)
        return pin_dispatch(p, cmd, op);
    if (p->kind == IAM_APP) {
        // No test-store commands or authentication operations can fall through.
        const struct fl_iam_operation *call = fl_iam_operation(cmd);
        if (!call)
            return TEEC_ERROR_NOT_SUPPORTED;
        const uint32_t *sizes = call->sizes;
        if (!op || op->paramTypes != FL_IAM_INIT_TYPES)
            return TEEC_ERROR_BAD_PARAMETERS;
        for (unsigned i = 0; i < 3; ++i)
            if (op->params[i].tmpref.size != sizes[i] || !op->params[i].tmpref.buffer)
                return TEEC_ERROR_BAD_PARAMETERS;
        if (p->iam_initialized == (cmd == FL_IAM_INIT))
            return TEEC_ERROR_BAD_STATE;
        // Empty local database. No credential objects can be inserted.
        // Device ID and query selectors are never retained.
        memset(op->params[1].tmpref.buffer, 0, sizes[1]);
        memset(op->params[2].tmpref.buffer, 0, sizes[2]);
        // 0x89288 reads the operation result at offset 0. The following
        // byte is a fatal-engine flag. Empty lists carry no records.
        memcpy(op->params[2].tmpref.buffer, &call->status, sizeof call->status);
        if (cmd == FL_IAM_INIT)
            p->iam_initialized = true;
        return TEEC_SUCCESS;
    }
    uint32_t types = op ? op->paramTypes : 0;
    switch (cmd) {
    case FL_TEE_PUT:
    case FL_TEE_GET:
    case FL_TEE_DELETE: {
        unsigned expected = cmd == FL_TEE_GET ? 0x65 : cmd == FL_TEE_PUT ? 0x55 : 5;
        if (types != expected)
            return TEEC_ERROR_BAD_PARAMETERS;
        TEEC_TempMemoryReference id = op->params[0].tmpref;
        uint32_t index;
        if (!id.buffer || id.size != sizeof index)
            return TEEC_ERROR_BAD_PARAMETERS;
        memcpy(&index, id.buffer, sizeof index);
        if (index >= FL_TEE_SLOTS)
            return TEEC_ERROR_BAD_PARAMETERS;
        unsigned i = 0;
        while (i < NCTX && contexts[i] != p->parent)
            ++i;
        if (i == NCTX)
            return TEEC_ERROR_BAD_STATE;
        struct object *obj = &objects[i][index];
        if (cmd == FL_TEE_PUT) {
            TEEC_TempMemoryReference value = op->params[1].tmpref;
            if (value.size > LIMIT || (value.size && !value.buffer))
                return TEEC_ERROR_BAD_PARAMETERS;
            memset(obj, 0, sizeof *obj);
            if (value.size)
                memcpy(obj->bytes, value.buffer, value.size);
            obj->length = value.size;
            obj->present = true;
            return TEEC_SUCCESS;
        }
        if (!obj->present)
            return TEEC_ERROR_ITEM_NOT_FOUND;
        if (cmd == FL_TEE_GET)
            return output(&op->params[1].tmpref, obj->bytes, obj->length);
        memset(obj, 0, sizeof *obj);
        return TEEC_SUCCESS;
    }
    case FL_TEE_ECHO:
    case FL_TEE_WRITE: {
        unsigned expect = TEEC_MEMREF_TEMP_INPUT;
        if (cmd == FL_TEE_ECHO)
            expect |= TEEC_MEMREF_TEMP_OUTPUT << 4;
        if (types != expect)
            return TEEC_ERROR_BAD_PARAMETERS;
        TEEC_TempMemoryReference in = op->params[0].tmpref;
        if (in.size > LIMIT || (in.size && !in.buffer))
            return TEEC_ERROR_BAD_PARAMETERS;
        if (cmd == FL_TEE_ECHO)
            return output(&op->params[1].tmpref, in.buffer, in.size);
        memset(p->bytes, 0, sizeof p->bytes);
        if (in.size)
            memcpy(p->bytes, in.buffer, in.size);
        p->length = in.size;
        return TEEC_SUCCESS;
    }
    case FL_TEE_READ:
        if (types != TEEC_MEMREF_TEMP_OUTPUT)
            return TEEC_ERROR_BAD_PARAMETERS;
        return output(&op->params[0].tmpref, p->bytes, p->length);
    case FL_TEE_CLEAR:
        if (types)
            return TEEC_ERROR_BAD_PARAMETERS;
        memset(p->bytes, 0, sizeof p->bytes);
        p->length = 0;
        return TEEC_SUCCESS;
    default:
        return TEEC_ERROR_NOT_SUPPORTED;
    }
}
static TEEC_Result invoke(TEEC_Session *s, uint32_t cmd, TEEC_Operation *op, uint32_t *origin) {
    pthread_mutex_lock(&guard);
    struct session *p = lookup(s);
    if (!p)
        return done(TEEC_ERROR_BAD_STATE, origin, TEEC_ORIGIN_API);
    if (op && op->cancel_flag)
        return done(TEEC_ERROR_CANCEL, origin, TEEC_ORIGIN_API);
    return done(dispatch(p, cmd, op), origin, TEEC_ORIGIN_TRUSTED_APP);
}
int fl_tee_sim_start(void) {
    const struct fl_tee_backend sim = {init, fini, open_session, close_session, invoke};
    return fl_tee_bind(&sim);
}
