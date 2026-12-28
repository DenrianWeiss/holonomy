// SPDX-License-Identifier: GPL-2.0-only
#include "commercial_ta.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#ifdef __Fuchsia__
#include <zircon/syscalls.h>
#elif defined(__APPLE__)
#elif defined(__linux__)
#include <sys/random.h>
#endif

const TEEC_UUID fl_dha_uuid = {0xcde58ae0, 0x67d1, 0x4508,
                              {0xbd, 0x35, 0xe6, 0xdc, 0xd1, 0x4f, 0x2f, 0x6d}};
const TEEC_UUID fl_as_uuid = {0x62e3902e, 0x7db5, 0x4c05,
                             {0x97, 0xf7, 0x9a, 0x3a, 0x62, 0x61, 0x26, 0x9f}};
const TEEC_UUID fl_dstb_tee_uuid = {0x9fc2b711, 0x5ffa, 0x4390,
                                  {0x9c, 0x45, 0x7a, 0x1a, 0xf9, 0x0f, 0x99, 0xae}};
const TEEC_UUID fl_se_diag_uuid = {0xe0383315, 0x4ae7, 0x466f,
                                 {0xa4, 0x80, 0x53, 0xaf, 0x24, 0x4b, 0xe4, 0xab}};
const TEEC_UUID fl_privacy_uuid = {0x53933180, 0xc8b0, 0x4a83,
                                 {0x88, 0xd7, 0x8c, 0x76, 0xd2, 0x11, 0x7d, 0x19}};
const TEEC_UUID fl_nonce_uuid = {0x9a8b3486, 0x3971, 0x43ce,
                               {0xb4, 0xbf, 0x9f, 0x47, 0xf7, 0x4a, 0x11, 0xbf}};

enum { COMM_LOADED_MAX = 512, COMM_NONCE_SLOTS = 2 };
static pthread_mutex_t loaded_guard = PTHREAD_MUTEX_INITIALIZER;
static TEEC_UUID loaded_uuids[COMM_LOADED_MAX];
static unsigned loaded_count;

static bool uuid_nil(const TEEC_UUID *id) {
    uint8_t bytes[sizeof *id];
    memcpy(bytes, id, sizeof bytes);
    uint8_t any = 0;
    for (unsigned i = 0; i < sizeof bytes; ++i)
        any |= bytes[i];
    return !any;
}

void fl_sim_register_loaded_uuid(const uint8_t uuid_le[16]) {
    if (!uuid_le)
        return;
    TEEC_UUID id;
    memcpy(&id, uuid_le, sizeof id);
    if (uuid_nil(&id))
        return;
    pthread_mutex_lock(&loaded_guard);
    bool known = false;
    for (unsigned i = 0; i < loaded_count; ++i)
        if (!memcmp(&loaded_uuids[i], &id, sizeof id))
            known = true;
    if (!known && loaded_count < COMM_LOADED_MAX)
        loaded_uuids[loaded_count++] = id;
    pthread_mutex_unlock(&loaded_guard);
}

static bool loaded_contains(const TEEC_UUID *id) {
    pthread_mutex_lock(&loaded_guard);
    bool found = false;
    for (unsigned i = 0; i < loaded_count; ++i)
        if (!memcmp(&loaded_uuids[i], id, sizeof *id)) {
            found = true;
            break;
        }
    pthread_mutex_unlock(&loaded_guard);
    return found;
}

enum fl_commercial_kind fl_sim_commercial_kind(const TEEC_UUID *id) {
    if (!id)
        return FL_COMM_NONE;
    if (!memcmp(id, &fl_dha_uuid, sizeof *id)) return FL_COMM_DHA;
    if (!memcmp(id, &fl_as_uuid, sizeof *id)) return FL_COMM_AS;
    if (!memcmp(id, &fl_dstb_tee_uuid, sizeof *id)) return FL_COMM_DSTB;
    if (!memcmp(id, &fl_se_diag_uuid, sizeof *id)) return FL_COMM_SE_DIAG;
    if (!memcmp(id, &fl_privacy_uuid, sizeof *id)) return FL_COMM_PRIVACY;
    if (!memcmp(id, &fl_nonce_uuid, sizeof *id)) return FL_COMM_NONCE;
    return loaded_contains(id) ? FL_COMM_LOADED : FL_COMM_NONE;
}

static void (*random_override)(void *, size_t);
void fl_sim_commercial_set_random(void (*draw)(void *, size_t)) {
    random_override = draw;
}
static void comm_random(void *out, size_t size) {
    if (random_override) {
        random_override(out, size);
        return;
    }
#ifdef __Fuchsia__
    zx_cprng_draw(out, size);
#elif defined(__APPLE__)
    arc4random_buf(out, size);
#elif defined(__linux__)
    uint8_t *p = out;
    size_t left = size;
    while (left) {
        ssize_t n = getrandom(p, left, 0);
        if (n <= 0)
            break;
        p += n;
        left -= (size_t)n;
    }
#else
    (void)out;
    (void)size;
#endif
}

enum { COMM_OPEN_VERSION = 2 };
static TEEC_Result commercial_open_check(const TEEC_UUID *id, uint32_t method,
                                         const void *data, TEEC_Operation *op) {
    if (method != TEEC_LOGIN_IDENTIFY || data)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t types = op ? op->paramTypes : 0;
    if (!memcmp(id, &fl_dstb_tee_uuid, sizeof *id) ||
        !memcmp(id, &fl_se_diag_uuid, sizeof *id) ||
        !memcmp(id, &fl_nonce_uuid, sizeof *id))
        return types == 0 ? TEEC_SUCCESS : TEEC_ERROR_BAD_PARAMETERS;
    return (types == 0 || types == COMM_OPEN_VERSION) ? TEEC_SUCCESS : TEEC_ERROR_BAD_PARAMETERS;
}

static void commercial_open_value(const TEEC_UUID *id, TEEC_Operation *op) {
    if (!op)
        return;
    unsigned type = op->paramTypes & 15;
    if (type == TEEC_VALUE_OUTPUT || type == TEEC_VALUE_INOUT) {
        bool version = !memcmp(id, &fl_dha_uuid, sizeof *id) ||
                       !memcmp(id, &fl_as_uuid, sizeof *id) ||
                       !memcmp(id, &fl_privacy_uuid, sizeof *id);
        op->params[0].value = (TEEC_Value){version ? 1u : 0u, 0};
    }
}

struct comm_cmd_abi { uint32_t cmd, types; };
static const struct comm_cmd_abi dha_abis[] = {
    {2, 0x2}, {3, 0x2}, {4, 0x6665}, {5, 0x555}, {6, 0x6665}, {7, 0x511},
    {8, 0x6}, {9, 0x6}, {10, 0x61}, {11, 0x51}, {12, 0x61}, {13, 0x51},
    {19, 0x166}, {20, 0x555}, {21, 0x166}, {22, 0x1555}, {23, 0x1615},
    {24, 0x6365}, {25, 0x2}, {29, 0x5}, {31, 0x21}, {35, 0x6}, {36, 0x6},
    {37, 0x5}, {38, 0x6}, {39, 0x5}, {40, 0x5}, {41, 0x665}, {42, 0x61},
    {43, 0x61}, {44, 0x6}, {48, 0x75}, {49, 0x55}, {50, 0x55}, {51, 0x36},
    {52, 0x5}, {54, 0x25}, {56, 0x5}, {57, 0x222}, {64, 0x11},
    {0x20, 0x111}, {0x22, 0x1111}
};
static const struct comm_cmd_abi as_abis[] = {
    {14, 0x6}, {15, 0x5}, {26, 0x5}, {27, 0x1}, {28, 0x665}
};

static bool abi_types(const struct comm_cmd_abi *table, size_t count, uint32_t cmd,
                      uint32_t *types) {
    for (size_t i = 0; i < count; ++i)
        if (table[i].cmd == cmd) {
            *types = table[i].types;
            return true;
        }
    return false;
}

static bool temp_in(const TEEC_TempMemoryReference *m, uint32_t min_size, uint32_t max_size) {
    return m->size >= min_size && m->size <= max_size && (!m->size || m->buffer);
}

static TEEC_Result zero_blob_out(TEEC_Operation *op, unsigned i, uint32_t bytes) {
    TEEC_TempMemoryReference *out = &op->params[i].tmpref;
    uint32_t capacity = out->size;
    out->size = bytes;
    if (capacity < bytes)
        return TEEC_ERROR_SHORT_BUFFER;
    if (bytes && !out->buffer)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (bytes)
        memset(out->buffer, 0, bytes);
    return TEEC_SUCCESS;
}

static TEEC_Result zero_keep_size(TEEC_Operation *op, unsigned i, uint32_t max_bytes) {
    TEEC_TempMemoryReference *out = &op->params[i].tmpref;
    if (out->size && !out->buffer)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t n = out->size < max_bytes ? out->size : max_bytes;
    if (n)
        memset(out->buffer, 0, n);
    return TEEC_SUCCESS;
}

static void generic_outputs(TEEC_Operation *op) {
    if (!op)
        return;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned t = (op->paramTypes >> (4 * i)) & 15;
        if (t == TEEC_VALUE_OUTPUT)
            op->params[i].value = (TEEC_Value){0, 0};
        else if (t == TEEC_MEMREF_TEMP_OUTPUT && op->params[i].tmpref.buffer)
            memset(op->params[i].tmpref.buffer, 0, op->params[i].tmpref.size);
    }
}

struct blob_slot { bool used; uint32_t key, size; uint8_t bytes[4096]; };
struct fence_slot { bool used; uint32_t id; uint8_t bytes[48]; };
struct tag_slot { bool used; uint8_t key[12]; uint32_t size; uint8_t bytes[4096]; };
struct device_slot { bool used; uint32_t key; uint8_t bytes[30]; };

static uint8_t risk_factor[1024];
static uint32_t risk_factor_len = sizeof risk_factor;
static struct fence_slot fences[64];
static unsigned fence_count, fence_rr;
static struct blob_slot rpmb_blobs[64];
static unsigned rpmb_rr;
static struct device_slot device_events[64];
static unsigned device_rr;
static struct tag_slot blackbox_tags[16];
static unsigned blackbox_rr;
static uint32_t report_count, risk_event_count, risk_state;
static uint8_t afu_info[34], usb_list[4008], eavesdrop_state[16], usb_shield[16];
static uint8_t boot_sec_status[16];
static uint32_t rollback_values[3];

static uint32_t read_u32_le(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof v);
    return v;
}
static void write_u32_le(uint8_t *p, uint32_t v) {
    memcpy(p, &v, sizeof v);
}

static TEEC_Result dha_dispatch(uint32_t cmd, TEEC_Operation *op) {
    uint32_t types = op ? op->paramTypes : 0;
    uint32_t expected = 0;
    if (!abi_types(dha_abis, sizeof dha_abis / sizeof *dha_abis, cmd, &expected)) {
        generic_outputs(op);
        return TEEC_SUCCESS;
    }
    if (types != expected)
        return TEEC_ERROR_BAD_PARAMETERS;
    switch (cmd) {
    case 2:
    case 3:
    case 25:
        op->params[0].value = (TEEC_Value){0, 0};
        return TEEC_SUCCESS;
    case 4:
        if (!temp_in(&op->params[0].tmpref, 0, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        for (unsigned i = 1; i <= 3; ++i)
            zero_keep_size(op, i, 0x10000);
        op->params[1].tmpref.size = 0;
        op->params[2].tmpref.size = 0;
        op->params[3].tmpref.size = 0;
        return TEEC_SUCCESS;
    case 5:
    case 20:
        for (unsigned i = 0; i < 3; ++i)
            if (!temp_in(&op->params[i].tmpref, 0, 8u << 20))
                return TEEC_ERROR_BAD_PARAMETERS;
        return TEEC_SUCCESS;
    case 6:
        if (!temp_in(&op->params[0].tmpref, 0, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        if (op->params[1].tmpref.size < 96) {
            op->params[1].tmpref.size = 96;
            return TEEC_ERROR_SHORT_BUFFER;
        }
        zero_keep_size(op, 1, 96);
        zero_keep_size(op, 2, 2048);
        zero_keep_size(op, 3, 66560);
        op->params[1].tmpref.size = 96;
        return TEEC_SUCCESS;
    case 7:
        if (!temp_in(&op->params[2].tmpref, 0, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        return TEEC_SUCCESS;
    case 8:
        return zero_blob_out(op, 0, 680);
    case 9:
        return zero_blob_out(op, 0, 200);
    case 10: {
        uint32_t key = op->params[0].value.a;
        for (unsigned i = 0; i < 64; ++i)
            if (rpmb_blobs[i].used && rpmb_blobs[i].key == key)
                return output(&op->params[1].tmpref, rpmb_blobs[i].bytes, rpmb_blobs[i].size);
        return output(&op->params[1].tmpref, NULL, 0);
    }
    case 11: {
        TEEC_TempMemoryReference *in = &op->params[1].tmpref;
        if (!temp_in(in, 0, 4096))
            return TEEC_ERROR_BAD_PARAMETERS;
        uint32_t key = op->params[0].value.a;
        unsigned slot = rpmb_rr++ % 64;
        for (unsigned i = 0; i < 64; ++i)
            if (rpmb_blobs[i].used && rpmb_blobs[i].key == key) {
                slot = i;
                break;
            }
        for (unsigned i = 0; i < 64; ++i)
            if (!rpmb_blobs[i].used) {
                slot = i;
                break;
            }
        struct blob_slot *b = &rpmb_blobs[slot];
        memset(b->bytes, 0, sizeof b->bytes);
        if (in->size)
            memcpy(b->bytes, in->buffer, in->size);
        b->size = in->size;
        b->key = key;
        b->used = true;
        return TEEC_SUCCESS;
    }
    case 12: {
        uint32_t key = op->params[0].value.a;
        for (unsigned i = 0; i < 64; ++i)
            if (device_events[i].used && device_events[i].key == key)
                return output(&op->params[1].tmpref, device_events[i].bytes, 30);
        uint8_t empty[30] = {0};
        return output(&op->params[1].tmpref, empty, sizeof empty);
    }
    case 13: {
        TEEC_TempMemoryReference *in = &op->params[1].tmpref;
        if (!temp_in(in, 12, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        uint32_t key = op->params[0].value.a;
        unsigned slot = device_rr++ % 64;
        for (unsigned i = 0; i < 64; ++i)
            if (device_events[i].used && device_events[i].key == key) {
                slot = i;
                break;
            }
        for (unsigned i = 0; i < 64; ++i)
            if (!device_events[i].used) {
                slot = i;
                break;
            }
        memset(&device_events[slot], 0, sizeof device_events[slot]);
        memcpy(device_events[slot].bytes, in->buffer, in->size < 30 ? in->size : 30);
        device_events[slot].key = key;
        device_events[slot].used = true;
        return TEEC_SUCCESS;
    }
    case 19:
    case 21:
        zero_keep_size(op, 0, 20);
        zero_keep_size(op, 1, 8192);
        op->params[0].tmpref.size = 0;
        op->params[1].tmpref.size = 0;
        return TEEC_SUCCESS;
    case 22:
        if (!temp_in(&op->params[0].tmpref, 0, 8u << 20) ||
            !temp_in(&op->params[1].tmpref, 0, 8u << 20) ||
            !temp_in(&op->params[2].tmpref, 0, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        return TEEC_SUCCESS;
    case 23:
        if (!temp_in(&op->params[0].tmpref, 0, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        return zero_blob_out(op, 2, 5);
    case 24:
        if (!temp_in(&op->params[0].tmpref, 0, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        zero_keep_size(op, 1, 8192);
        zero_keep_size(op, 3, 512);
        return TEEC_SUCCESS;
    case 29:
    case 40:
    case 52:
        return temp_in(&op->params[0].tmpref, 0, 8u << 20) ? TEEC_SUCCESS
                                                         : TEEC_ERROR_BAD_PARAMETERS;
    case 31:
        op->params[1].value = (TEEC_Value){1, 0};
        return TEEC_SUCCESS;
    case 0x20:
        write_u32_le(eavesdrop_state + 0, op->params[0].value.a);
        write_u32_le(eavesdrop_state + 4, op->params[1].value.a);
        write_u32_le(eavesdrop_state + 8, op->params[2].value.a);
        return TEEC_SUCCESS;
    case 0x22:
        write_u32_le(eavesdrop_state + 0, op->params[0].value.a);
        write_u32_le(eavesdrop_state + 4, op->params[1].value.a);
        write_u32_le(eavesdrop_state + 8, op->params[2].value.a);
        write_u32_le(eavesdrop_state + 12, op->params[3].value.a);
        return TEEC_SUCCESS;
    case 35:
        return output(&op->params[0].tmpref, eavesdrop_state, sizeof eavesdrop_state);
    case 36:
        return output(&op->params[0].tmpref, afu_info, sizeof afu_info);
    case 37:
        if (!temp_in(&op->params[0].tmpref, sizeof afu_info, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        memcpy(afu_info, op->params[0].tmpref.buffer, sizeof afu_info);
        return TEEC_SUCCESS;
    case 38:
        return output(&op->params[0].tmpref, usb_list, sizeof usb_list);
    case 39:
        if (!temp_in(&op->params[0].tmpref, sizeof usb_list, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        memcpy(usb_list, op->params[0].tmpref.buffer, sizeof usb_list);
        return TEEC_SUCCESS;
    case 41:
        if (!temp_in(&op->params[0].tmpref, 0, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        zero_keep_size(op, 1, 556);
        zero_keep_size(op, 2, 512);
        return TEEC_SUCCESS;
    case 42:
        return zero_blob_out(op, 1, 12);
    case 43:
        return zero_keep_size(op, 1, 512);
    case 44:
        return output(&op->params[0].tmpref, usb_shield, sizeof usb_shield);
    case 48: {
        if (!temp_in(&op->params[0].tmpref, 12, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        const uint8_t *key = op->params[0].tmpref.buffer;
        for (unsigned i = 0; i < 16; ++i)
            if (blackbox_tags[i].used && !memcmp(blackbox_tags[i].key, key, 12))
                return output(&op->params[1].tmpref, blackbox_tags[i].bytes,
                              blackbox_tags[i].size);
        return output(&op->params[1].tmpref, NULL, 0);
    }
    case 49:
    case 50: {
        if (!temp_in(&op->params[0].tmpref, 12, 8u << 20) ||
            !temp_in(&op->params[1].tmpref, 0, sizeof blackbox_tags[0].bytes))
            return TEEC_ERROR_BAD_PARAMETERS;
        if (cmd == 50)
            ++report_count;
        const uint8_t *key = op->params[0].tmpref.buffer;
        unsigned slot = blackbox_rr++ % 16;
        for (unsigned i = 0; i < 16; ++i)
            if (blackbox_tags[i].used && !memcmp(blackbox_tags[i].key, key, 12)) {
                slot = i;
                break;
            }
        for (unsigned i = 0; i < 16; ++i)
            if (!blackbox_tags[i].used) {
                slot = i;
                break;
            }
        struct tag_slot *t = &blackbox_tags[slot];
        memset(t->bytes, 0, sizeof t->bytes);
        if (op->params[1].tmpref.size)
            memcpy(t->bytes, op->params[1].tmpref.buffer, op->params[1].tmpref.size);
        memcpy(t->key, key, 12);
        t->size = op->params[1].tmpref.size;
        t->used = true;
        return TEEC_SUCCESS;
    }
    case 51:
        return zero_blob_out(op, 0, 0);
    case 54:
        op->params[1].value = (TEEC_Value){report_count, 0};
        return TEEC_SUCCESS;
    case 56:
        if (!temp_in(&op->params[0].tmpref, sizeof boot_sec_status, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        memcpy(boot_sec_status, op->params[0].tmpref.buffer, sizeof boot_sec_status);
        rollback_values[2] = read_u32_le(boot_sec_status);
        return TEEC_SUCCESS;
    case 57:
        for (unsigned i = 0; i < 3; ++i)
            op->params[i].value = (TEEC_Value){rollback_values[i], 0};
        return TEEC_SUCCESS;
    case 64:
        rollback_values[0] = op->params[0].value.a;
        rollback_values[1] = op->params[1].value.a;
        return TEEC_SUCCESS;
    default:
        return TEEC_SUCCESS;
    }
}

static TEEC_Result as_dispatch(uint32_t cmd, TEEC_Operation *op) {
    uint32_t types = 0;
    if (!abi_types(as_abis, sizeof as_abis / sizeof *as_abis, cmd, &types)) {
        generic_outputs(op);
        return TEEC_SUCCESS;
    }
    if (!op || op->paramTypes != types)
        return TEEC_ERROR_BAD_PARAMETERS;
    switch (cmd) {
    case 14:
        return output(&op->params[0].tmpref, risk_factor, risk_factor_len);
    case 15: {
        TEEC_TempMemoryReference *in = &op->params[0].tmpref;
        if (!temp_in(in, 0, sizeof risk_factor))
            return TEEC_ERROR_BAD_PARAMETERS;
        memset(risk_factor, 0, sizeof risk_factor);
        if (in->size)
            memcpy(risk_factor, in->buffer, in->size);
        risk_factor_len = in->size ? in->size : sizeof risk_factor;
        return TEEC_SUCCESS;
    }
    case 26: {
        if (!temp_in(&op->params[0].tmpref, 48, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        const uint8_t *src = op->params[0].tmpref.buffer;
        uint32_t id = read_u32_le(src);
        unsigned slot = fence_rr++ % 64;
        bool exists = false;
        for (unsigned i = 0; i < 64; ++i)
            if (fences[i].used && fences[i].id == id) {
                slot = i;
                exists = true;
                break;
            }
        if (!exists)
            for (unsigned i = 0; i < 64; ++i)
                if (!fences[i].used) {
                    slot = i;
                    break;
                }
        memcpy(fences[slot].bytes, src, 48);
        fences[slot].id = id;
        fences[slot].used = true;
        if (!exists && fence_count < 64)
            ++fence_count;
        return TEEC_SUCCESS;
    }
    case 27: {
        uint32_t id = op->params[0].value.a;
        for (unsigned i = 0; i < 64; ++i)
            if (fences[i].used && fences[i].id == id) {
                memset(&fences[i], 0, sizeof fences[i]);
                if (fence_count)
                    --fence_count;
                break;
            }
        return TEEC_SUCCESS;
    }
    case 28: {
        if (!temp_in(&op->params[0].tmpref, 12, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        ++risk_event_count;
        const uint8_t *ev = op->params[0].tmpref.buffer;
        risk_state ^= read_u32_le(ev) ^ (read_u32_le(ev + 4) + risk_event_count);
        uint32_t summary[3] = {risk_event_count, risk_state, fence_count};
        TEEC_Result r = output(&op->params[1].tmpref, risk_factor, sizeof risk_factor);
        if (r != TEEC_SUCCESS)
            return r;
        return output(&op->params[2].tmpref, summary, sizeof summary);
    }
    default:
        return TEEC_SUCCESS;
    }
}

static uint8_t nonces[COMM_NONCE_SLOTS][8];
static uint8_t nonce_updata[COMM_NONCE_SLOTS];
static uint32_t nonce_updates;
static bool nonce_initialized;
static unsigned nonce_switch_flag = 1;

static TEEC_Result nonce_dispatch(uint32_t cmd, TEEC_Operation *op) {
    uint32_t types = op ? op->paramTypes : 0;
    if (!nonce_initialized) {
        comm_random(nonces[0], 8);
        comm_random(nonces[1], 8);
        nonce_initialized = true;
    }
    switch (cmd) {
    case 1:
    case 4:
    case 2:
    case 5:
    case 3:
    case 6:
    case 7:
    case 8:
        if (types != 0x6200)
            return TEEC_ERROR_BAD_PARAMETERS;
        break;
    case 9:
        if (types != 0x200)
            return TEEC_ERROR_BAD_PARAMETERS;
        op->params[2].value = (TEEC_Value){nonce_switch_flag, 0};
        return TEEC_SUCCESS;
    case 10: {
        if (types != 0x100)
            return TEEC_ERROR_BAD_PARAMETERS;
        uint32_t flag = op->params[2].value.a;
        if (flag >= 2)
            return TEEC_ERROR_BAD_PARAMETERS;
        nonce_switch_flag = flag;
        return TEEC_SUCCESS;
    }
    case 11: {
        if (types != 0x5200)
            return TEEC_ERROR_BAD_PARAMETERS;
        TEEC_TempMemoryReference *in = &op->params[3].tmpref;
        if (!in->size || in->size > 4096 || !in->buffer)
            return TEEC_ERROR_BAD_PARAMETERS;
        op->params[2].value = (TEEC_Value){1, 0};
        return TEEC_SUCCESS;
    }
    default:
        generic_outputs(op);
        return TEEC_SUCCESS;
    }
    unsigned slot = (cmd >= 4 && cmd <= 6) ? 1 : 0;
    TEEC_TempMemoryReference *out = &op->params[3].tmpref;
    if (cmd == 1 || cmd == 4) {
        if (out->size < 8) {
            out->size = 8;
            return TEEC_ERROR_SHORT_BUFFER;
        }
        memcpy(out->buffer, nonces[slot], 8);
        out->size = 8;
        op->params[2].value = (TEEC_Value){nonce_updata[slot], 0};
        nonce_updata[slot] = 0;
        return TEEC_SUCCESS;
    }
    if (cmd == 2 || cmd == 5) {
        if (out->size < 4) {
            out->size = 4;
            return TEEC_ERROR_SHORT_BUFFER;
        }
        comm_random(nonces[slot], 8);
        nonce_updata[slot] = 1;
        ++nonce_updates;
        write_u32_le(out->buffer, nonce_updates);
        out->size = 4;
        op->params[2].value = (TEEC_Value){1, 0};
        return TEEC_SUCCESS;
    }
    if (cmd == 3 || cmd == 6) {
        if (out->size < 4) {
            out->size = 4;
            return TEEC_ERROR_SHORT_BUFFER;
        }
        write_u32_le(out->buffer, 1);
        out->size = 4;
        op->params[2].value = (TEEC_Value){nonce_switch_flag, 0};
        return TEEC_SUCCESS;
    }
    if (out->size < 32) {
        out->size = 32;
        return TEEC_ERROR_SHORT_BUFFER;
    }
    uint8_t sync[32] = {0};
    memcpy(sync, nonces[0], 8);
    memcpy(sync + 8, nonces[1], 8);
    memcpy(sync + 16, nonces[0], 8);
    memcpy(sync + 24, nonces[1], 8);
    memcpy(out->buffer, sync, sizeof sync);
    out->size = 32;
    op->params[2].value = (TEEC_Value){0, 0};
    return TEEC_SUCCESS;
}

static TEEC_Result dstb_dispatch(uint32_t cmd, TEEC_Operation *op) {
    uint32_t types = op ? op->paramTypes : 0;
    if (cmd == 1) {
        if (types != TEEC_VALUE_OUTPUT)
            return TEEC_ERROR_BAD_PARAMETERS;
        op->params[0].value = (TEEC_Value){1, 0};
        return TEEC_SUCCESS;
    }
    generic_outputs(op);
    return TEEC_SUCCESS;
}

static TEEC_Result se_diag_dispatch(uint32_t cmd, TEEC_Operation *op) {
    uint32_t types = op ? op->paramTypes : 0;
    if (cmd != 0x1a)
        return generic_outputs(op), TEEC_SUCCESS;
    if (types != 0x61)
        return TEEC_ERROR_BAD_PARAMETERS;
    return zero_blob_out(op, 1, 1544);
}

static uint32_t privacy_state;
static TEEC_Result privacy_dispatch(uint32_t cmd, TEEC_Operation *op) {
    uint32_t types = op ? op->paramTypes : 0;
    switch (cmd) {
    case 0x401:
        if (types != 0x5 || !temp_in(&op->params[0].tmpref, 24, 8u << 20))
            return TEEC_ERROR_BAD_PARAMETERS;
        memcpy(&privacy_state, op->params[0].tmpref.buffer, 4);
        return TEEC_SUCCESS;
    case 0x402:
        if (types != 0x1)
            return TEEC_ERROR_BAD_PARAMETERS;
        privacy_state = op->params[0].value.a;
        return TEEC_SUCCESS;
    case 0x403:
        if (types != 0x26)
            return TEEC_ERROR_BAD_PARAMETERS;
        op->params[0].tmpref.size = 0;
        op->params[1].value = (TEEC_Value){0, 0};
        return TEEC_SUCCESS;
    case 0x405:
        if (types != 0x6)
            return TEEC_ERROR_BAD_PARAMETERS;
        return output(&op->params[0].tmpref, &privacy_state, sizeof privacy_state);
    case 0x406:
        if (types != 0x1)
            return TEEC_ERROR_BAD_PARAMETERS;
        privacy_state = op->params[0].value.a;
        return TEEC_SUCCESS;
    default:
        generic_outputs(op);
        return TEEC_SUCCESS;
    }
}

static TEEC_Result commercial_sim_dispatch(struct session *p, uint32_t cmd, TEEC_Operation *op) {
    switch (fl_sim_commercial_kind(&p->uuid)) {
    case FL_COMM_DHA: return dha_dispatch(cmd, op);
    case FL_COMM_AS: return as_dispatch(cmd, op);
    case FL_COMM_DSTB: return dstb_dispatch(cmd, op);
    case FL_COMM_SE_DIAG: return se_diag_dispatch(cmd, op);
    case FL_COMM_PRIVACY: return privacy_dispatch(cmd, op);
    case FL_COMM_NONCE: return nonce_dispatch(cmd, op);
    default:
        generic_outputs(op);
        return TEEC_SUCCESS;
    }
}
