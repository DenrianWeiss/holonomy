// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"
#include <string.h>

// Huawei 6.6 file_encry/fbex_uece.h and platform_include/see/fbe_ctrl.h.
// The ioctl number always encodes v0. CONFIG_FILE_ENCRY_ACCESS_CONTROL
// selects a larger input at build time, never by probing beyond v0.
struct fl_fbex_req {
    uint32_t double_id, single_id, status, length;
    uint8_t buf[64];
};
_Static_assert(sizeof(struct fl_fbex_req) == 80 && offsetof(struct fl_fbex_req, buf) == 16,
               "fbex_uece_req_v0");
enum { FL_FBEX_TOKEN_MAX = 1024, FL_FBEX_BLOCK_LEN = 60 };
struct fl_fbex_req_v1 {
    struct fl_fbex_req v0;
    uint32_t authtoken_len;
    uint8_t authtoken[FL_FBEX_TOKEN_MAX];
};
_Static_assert(sizeof(struct fl_fbex_req_v1) == 1108 &&
               offsetof(struct fl_fbex_req_v1, authtoken_len) == 80 &&
               offsetof(struct fl_fbex_req_v1, authtoken) == 84, "fbex_uece_req_v1");
#if defined(CONFIG_FBE_ACCESS_CONTROL) || defined(CONFIG_FILE_ENCRY_ACCESS_CONTROL)
#define FL_FBEX_ACCESS_CONTROL 1
#else
#define FL_FBEX_ACCESS_CONTROL 0
#endif
#define FL_FBEX_IO(n) (0xc0506600u | (n))
#define FL_FBEX_UNSUPPORTED 0xfbe30202u
#define FL_FBEX_NULL 0xfbe30207u
#define FL_FBEX_COPY 0xfbe30208u
#define FL_FBEX_IV 0xfbe3020bu
#define FL_FBEX_AUTHLEN 0xfbe30213u
#define FL_FBEX_EXISTS 0xfbe30031u

// App-key generation is get-or-create per (double_id, single_id, status):
// storage_daemon re-requests the key after session reset or service restart
// and links the returned bytes into its current keyring. The optional store
// persists the same bytes across RAM-cache eviction. It supplies no user
// authentication. The runner gate serializes calls. Descriptors do not own
// this state.
struct fl_fbex_key_id { uint32_t double_id, single_id, status; };
struct fl_fbex_sim {
    struct fl_fbex_issue { uint32_t double_id, single_id, status; uint8_t key[64]; } issued[4096];
    uint32_t locks[128];
    size_t count, locked;
    bool closed;
    TEEC_Result (*issue)(const uint32_t id[3], uint8_t out[64]);
};

static inline bool fl_fbex_allowed(unsigned uid, const char *domain, const char *exe) {
    return !uid && domain && !strcmp(domain, "u:r:storage_daemon:s0") &&
           exe && !strcmp(exe, "/system/bin/storage_daemon");
}

static inline void fl_fbex_clear(void *data, size_t size) {
    volatile unsigned char *p = data;
    for (size_t i = 0; i < size; ++i)
        p[i] = 0;
}
static inline void fl_fbex_wipe(struct fl_fbex_req *req) {
    fl_fbex_clear(req, sizeof *req);
}

static inline size_t fl_fbex_input_size(uint32_t cmd, bool access_control) {
    unsigned nr = cmd & 255;
    // 28 and 29 are on the separate UECE enhance device.
    if (cmd != FL_FBEX_IO(nr) || !((nr >= 20 && nr <= 27) || nr == 30))
        return 0;
    return access_control ? sizeof(struct fl_fbex_req_v1) : sizeof(struct fl_fbex_req);
}

static inline bool fl_fbex_locked(const struct fl_fbex_sim *sim, uint32_t single_id) {
    for (size_t i = 0; i < sim->locked; ++i)
        if (sim->locks[i] == single_id)
            return true;
    return sim->closed;
}

// Only a supervisor-owned buffer is passed to the simulated TA. The
// PARAM_TYPES and value slots follow file_encry_add_appkey2, command 0x54.
// No commercial TA session or test UUID is opened on behalf of the guest.
static inline TEEC_Result fl_fbex_appkey(struct fl_fbex_sim *sim, TEEC_Operation *op,
                                         void (*random_bytes)(void *, size_t)) {
    const unsigned types = TEEC_MEMREF_TEMP_INOUT | (TEEC_VALUE_INPUT << 4) |
                           (TEEC_VALUE_INPUT << 8) | (TEEC_VALUE_OUTPUT << 12);
    if (!op || !op->started || op->paramTypes != types || !random_bytes ||
        !op->params[0].tmpref.buffer || op->params[0].tmpref.size != 64)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (op->cancel_flag)
        return TEEC_ERROR_CANCEL;
    TEEC_Value user = op->params[1].value;
    uint32_t status = op->params[2].value.a;
    uint8_t *buf = op->params[0].tmpref.buffer;
    static const uint8_t empty[64];
    if (fl_fbex_locked(sim, user.b) || memcmp(buf, empty, sizeof empty))
        return TEEC_ERROR_ACCESS_DENIED;
    for (size_t i = 0; i < sim->count; ++i) {
        const struct fl_fbex_issue *p = &sim->issued[i];
        if (p->double_id == user.a && p->single_id == user.b && p->status == status) {
            memcpy(buf, p->key, sizeof p->key);
            op->params[3].value.a = sizeof empty;
            return TEEC_SUCCESS;
        }
    }
    if (sim->count == sizeof sim->issued / sizeof *sim->issued)
        return TEEC_ERROR_OUT_OF_MEMORY;
    if (sim->issue) {
        const uint32_t id[] = {user.a, user.b, status};
        TEEC_Result result = sim->issue(id, buf);
        if (result)
            return result;
    } else {
        random_bytes(buf, sizeof empty);
    }
    struct fl_fbex_issue *entry = &sim->issued[sim->count++];
    *entry = (struct fl_fbex_issue){.double_id = user.a, .single_id = user.b, .status = status};
    memcpy(entry->key, buf, sizeof entry->key);
    op->params[3].value.a = sizeof empty;
    return TEEC_SUCCESS;
}

static inline TEEC_Result fl_fbex_dispatch(struct fl_fbex_sim *sim, uint32_t cmd,
                                           struct fl_fbex_req *req,
                                           void (*random_bytes)(void *, size_t)) {
    if (!req)
        return FL_FBEX_NULL;
    switch (cmd) {
    case FL_FBEX_IO(25): { // HISI_FBEX_ADD_APPKEY2
        if (req->length != sizeof req->buf)
            return FL_FBEX_IV;
        TEEC_Operation op = {
            .started = 1, .paramTypes = 0x2117,
            .params = {
                {.tmpref = {req->buf, req->length}},
                {.value = {req->double_id, req->single_id}},
                {.value = {req->status, 0}},
            },
        };
        TEEC_Result rc = fl_fbex_appkey(sim, &op, random_bytes);
        if (!rc)
            req->length = op.params[3].value.a;
        return rc;
    }
    case FL_FBEX_IO(27): // LOCK_UECE uses the single user ID in fbex_uece.c.
        if (!fl_fbex_locked(sim, req->single_id)) {
            if (sim->locked == sizeof sim->locks / sizeof *sim->locks) {
                sim->closed = true;
                return TEEC_ERROR_OUT_OF_MEMORY;
            }
            sim->locks[sim->locked++] = req->single_id;
        }
        return TEEC_SUCCESS;
    case FL_FBEX_IO(20): // ADD_DE_CHANGE_USER_ID
        if (req->length != sizeof req->buf)
            return FL_FBEX_IV;
        return TEEC_ERROR_ACCESS_DENIED;
    case FL_FBEX_IO(22): // READ_UECE
    case FL_FBEX_IO(23): // WRITE_UECE
        if (req->length != FL_FBEX_BLOCK_LEN)
            return FL_FBEX_IV;
        return TEEC_ERROR_ACCESS_DENIED;
    case FL_FBEX_IO(21): // ADD_UECE
    case FL_FBEX_IO(24): // DEL_USER_PINCODE
    case FL_FBEX_IO(26): // CHANGE_PINCODE
    case FL_FBEX_IO(30): // UPDATE_KEY_CONTEXT
        // Neither the request's status nor an application key proves AFU.
        return TEEC_ERROR_ACCESS_DENIED;
    default:
        return FL_FBEX_UNSUPPORTED;
    }
}

// Only READ_UECE can attach an opaque temporary input in slot 3.
// The reference CA omits this slot on FBE3_ERROR_AUTHLEN. No TA here
// authenticates either form, so a bounded input also grants no access.
static inline TEEC_Result fl_fbex_token_check(const struct fl_fbex_req_v1 *req) {
    return req->authtoken_len && req->authtoken_len <= sizeof req->authtoken ?
           TEEC_SUCCESS : FL_FBEX_AUTHLEN;
}
static inline TEEC_Result fl_fbex_dispatch_v1(struct fl_fbex_sim *sim, uint32_t cmd,
                                              struct fl_fbex_req_v1 *req,
                                              void (*random_bytes)(void *, size_t)) {
    if (!req)
        return FL_FBEX_NULL;
    if (cmd == FL_FBEX_IO(22)) {
        if (req->v0.length != FL_FBEX_BLOCK_LEN)
            return FL_FBEX_IV;
        if (fl_fbex_token_check(req))
            return TEEC_ERROR_ACCESS_DENIED;
    }
    return fl_fbex_dispatch(sim, cmd, &req->v0, random_bytes);
}
