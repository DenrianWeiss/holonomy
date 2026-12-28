// SPDX-License-Identifier: GPL-2.0-only
#include "client.h"
#include "pin_ta.h"
#include "iam_ta.h"
#include "service_ta.h"
#include "commercial_ta.h"
#include <liblinux/fl_port.h>
#include <stdlib.h>
#include <string.h>
#ifdef FL_TEE_SIM
#include "../fuchsia-extension/guest.h"
#include "../ipc/hub.h"
#include <stdio.h>
#include <zircon/syscalls.h>
#elif defined(FL_TEE_HOST)
extern const char *exe_path;
unsigned guest_real_uid(void);
const char *guest_domain(void);
#endif

// The bootstrap selects one backend for the runner lifetime. A transport
// error must never send a request to the in-process test implementation.
#ifdef FL_IZIRCONEE
extern bool fl_iz_active(void);
#else
static inline bool fl_iz_active(void) { return false; }
#endif

int fl_tc_open(struct fl_tc_file *f, bool privileged) {
    if (TEEK_InitializeContext(NULL, &f->ctx))
        return -19;
    memset(f->sessions, 0, sizeof f->sessions);
    f->privileged = privileged;
    return 0;
}
void fl_tc_close(struct fl_tc_file *f) {
    TEEK_FinalizeContext(&f->ctx);
    memset(f, 0, sizeof *f);
}
static int load(void *dst, uintptr_t src, size_t len) {
    return !src || __arch_copy_from_user(dst, (const void *)src, len);
}
static int store(uintptr_t dst, const void *src, size_t len) {
    return !dst || __arch_copy_to_user((void *)dst, src, len);
}

static void release_slot_session(TEEC_Session *s) {
    if (s) {
        TEEK_CloseSession(s);
        *s = (TEEC_Session){0};
    }
}

// tzdriver/auth/auth_path_impl.c checks the caller at ioctl time. Paths,
// real uid and domains are from this image's cadaemon and teecd services.
static bool login_daemon(bool teecd_only) {
#if defined(FL_TEE_SIM) || defined(FL_TEE_HOST)
    const char *domain = guest_domain();
    if (!exe_path || !domain || guest_real_uid() != 6668)
        return false;
    return (!strcmp(domain, "u:r:teecd:s0") && !strcmp(exe_path, "/system/bin/teecd")) ||
           (!teecd_only && !strcmp(domain, "u:r:cadaemon:s0") &&
            (!strcmp(exe_path, "/system/bin/sa_main") || !strcmp(exe_path, "/system/bin/init")));
#else
    (void)teecd_only;
    return false;
#endif
}

static bool pin_client(const struct fl_tc_file *f) {
#if defined(FL_TEE_SIM) || defined(FL_TEE_HOST)
    const char *domain = guest_domain();
#ifdef FL_TEE_SIM
    unsigned pid, effective_uid, gid;
    guest_ids(&pid, &effective_uid, &gid);
    if (!pid || effective_uid != 1113)
        return false;
#endif
    return f->imported && f->login_setup && f->package_len && !f->privileged &&
           guest_real_uid() == 1113 && exe_path && !strcmp(exe_path, "/vendor/bin/hdf_devhost") &&
           domain && !strcmp(domain, "u:r:pin_auth_host:s0");
#else
    (void)f;
    return false;
#endif
}

static bool iam_client(const struct fl_tc_file *f) {
#if defined(FL_TEE_SIM) || defined(FL_TEE_HOST)
#ifdef FL_TEE_SIM
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (!pid || uid != 6668)
        return false;
#endif
    return !f->imported && f->login_setup && f->package_len && !f->privileged &&
           login_daemon(false) && !strcmp(guest_domain(), "u:r:cadaemon:s0") &&
           !strcmp(exe_path, "/system/bin/sa_main");
#else
    (void)f;
    return false;
#endif
}

#if defined(FL_TEE_SIM) || defined(FL_TEE_GATE_TEST)
#include <pthread.h>
#ifdef FL_TEE_GATE_TEST
extern void lock_guest(void), unlock_guest(void);
#endif
// tc_ioctl pins the open description. Only its active slot must stay
// reserved. Bound software generation to one worker per service process.
static pthread_mutex_t tc_work = PTHREAD_MUTEX_INITIALIZER;
static TEEC_Session *tc_busy; // protected by the guest gate
#endif

#include "service-client.inc"

static long vendor_result(bool iam, const struct fl_tc_request *r, unsigned cmd, long rc) {
#ifdef FL_TEE_SIM
    // Serialized by the guest gate. No UUID, payload, key, or address.
    // A second executor enumeration now precedes the PIN event query.
    // Preserve per-operation first observations even after a burst of calls.
    static unsigned counts[2], seen[2][35][2];
    unsigned samples = ++counts[iam];
    unsigned kind = cmd == FL_TC_OPEN ? 32 : cmd == FL_TC_CLOSE ? 33 :
                    r->command < 32 ? r->command : 34;
    unsigned n = ++seen[iam][kind][rc != 0];
    if (samples <= 12 || !(n & (n - 1))) {
        char line[144];
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        snprintf(line, sizeof line,
                 "FL_%s_SIM pid=%u ioctl=%x cmd=%u types=%x rc=%ld result=%x samples=%u\n",
                 iam ? "IAM" : "PIN", pid, cmd, r->command, r->types, rc, rc < 0 || cmd == FL_TC_CLOSE ? 0 : r->result, samples);
        zx_debug_write(line, strlen(line));
        if (iam && cmd == FL_TC_SEND && !rc && !r->result) {
            const struct fl_iam_operation *call = fl_iam_operation(r->command);
            if (call) {
                snprintf(line, sizeof line, "FL_IAM_STATUS pid=%u cmd=%u status=%u samples=%u\n",
                         pid, r->command, call->status, samples);
                zx_debug_write(line, strlen(line));
            }
        }
    }
#else
    (void)iam;
    (void)r;
    (void)cmd;
#endif
    return rc;
}

int fl_tc_export(const struct fl_tc_file *f, struct fl_tc_handoff *out) {
    if (!login_daemon(true) ||
        !f->ctx.dev || f->privileged || !f->login_setup || !f->package_len)
        return -13;
    for (unsigned i = 0; i < FL_TC_MAX_SESSIONS; ++i)
        if (f->sessions[i].session_id)
            return -16;
    *out = (struct fl_tc_handoff){f->package_len, f->public_key_len};
    return 0;
}

int fl_tc_import(struct fl_tc_file *f, const struct fl_tc_handoff *in) {
#ifdef CONFIG_TA_GET_CA_USERID
    const unsigned prefix = 4;
#else
    const unsigned prefix = 0;
#endif
    if (f->ctx.dev || in->package_len <= prefix || in->package_len >= 255 + prefix ||
        in->public_key_len > 1024)
        return -22;
    int rc = fl_tc_open(f, false);
    if (!rc) {
        f->login_setup = true;
        f->imported = true;
        f->package_len = in->package_len;
        f->public_key_len = in->public_key_len;
    }
    return rc;
}

// tzdriver/core/tc_client_driver.c, tc_ns_client_login_func. The runner
// serializes this ioctl with close under the guest gate. LOGIN submits
// metadata once per open file. It does not open or authenticate a session.
static long client_login(struct fl_tc_file *f, uintptr_t arg) {
    if (!login_daemon(false))
        return -14;
    if (!arg) {
        f->package_len = f->public_key_len = 0;
        return 0; // No debug information. Keep the one-shot latch.
    }
    if (f->login_setup)
        return -22;
    enum { package_max = 255, key_max = 1024 };
#ifdef CONFIG_TA_GET_CA_USERID
    enum { prefix = 4 };
#else
    enum { prefix = 0 };
#endif
    unsigned char wire[prefix + 8 + package_max + key_max];
    uint32_t package, key;
    long result = -22;
    if (load(wire, arg, sizeof wire))
        goto clear;
    memcpy(&package, wire + prefix, sizeof package);
    if (!package || package >= package_max)
        goto clear;
    memcpy(&key, wire + prefix + 4 + package, sizeof key);
    if (key > key_max)
        goto clear;
    f->package_len = package + prefix;
    f->public_key_len = key;
    f->login_setup = true;
    result = 0;
clear:
    // No trusted consumer in this backend. Never retain a key or package.
    for (size_t i = 0; i < sizeof wire; ++i)
        ((volatile unsigned char *)wire)[i] = 0;
    return result;
}

// The PIN and UserIAM discovery protocols use a different marshaller
// from the public test app. No commercial TA payload or credential is loaded. The optional
// .sec descriptor is checked only for consistency and the tzdriver size cap.
static int vendor_open(struct fl_tc_file *f, TEEC_Session *s, struct fl_tc_request *r, bool iam) {
    TEEC_Operation op = {.started = 1, .paramTypes = r->types, .cancel_flag = !!r->started};
    struct fl_tc_param p = r->params[0];
    if (r->command != GLOBAL_CMD_ID_OPEN_SESSION || r->login != TEEC_LOGIN_IDENTIFY ||
        r->login_data || r->session || r->types != TEEC_VALUE_OUTPUT ||
        !!r->file_buffer != !!r->file_size || r->file_size > (8u << 20))
        return -22;
    r->result = fl_iz_active()
        ? TEEK_OpenSession(&f->ctx, s, &r->uuid, r->login, NULL, &op, &r->origin)
        : (iam ? fl_iam_sim_open : fl_pin_sim_open)(&f->ctx, s, &op, &r->origin);
    if (!r->result) {
        // tc_ns_client_param.value has two separate user addresses.
        if (store(p.buffer, &op.params[0].value.a, 4) ||
            store(p.offset, &op.params[0].value.b, 4)) {
            release_slot_session(s);
            return -14;
        }
        r->session = s->session_id;
    }
    return 0;
}

static int iam_request(TEEC_Session *s, struct fl_tc_request *r) {
    TEEC_Operation op = {.started = 1, .paramTypes = r->types, .cancel_flag = !!r->started};
    const struct fl_iam_operation *call = fl_iam_operation(r->command);
    if (!call || r->types != FL_IAM_INIT_TYPES || op.cancel_flag) {
        r->result = TEEK_InvokeCommand(s, r->command, &op, &r->origin);
        return 0;
    }
    const uint32_t *sizes = call->sizes;
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t size;
        if (r->params[i].offset)
            return -22;
        if (load(&size, r->params[i].size_addr, sizeof size) || !r->params[i].buffer)
            return -14;
        if (size != sizes[i])
            return -22;
        op.params[i].tmpref.size = size;
    }
    // The sizes come only from the local allowlist, never the parcel.
    unsigned char *input = calloc(1, sizes[0] + sizes[1] + sizes[2]);
    if (!input)
        return -12;
    unsigned char *output = input + sizes[0];
    int rc = -14;
    if (!load(input, r->params[0].buffer, sizes[0])) {
        op.params[0].tmpref.buffer = input;
        op.params[1].tmpref.buffer = output;
        op.params[2].tmpref.buffer = output + sizes[1];
        r->result = TEEK_InvokeCommand(s, r->command, &op, &r->origin);
        rc = 0;
        if (!r->result && (store(r->params[1].buffer, output, sizes[1]) ||
                           store(r->params[2].buffer, output + sizes[1], sizes[2]))) {
            if (r->command == FL_IAM_INIT)
                release_slot_session(s);
            rc = -14;
        }
    }
    for (unsigned i = 0; i < sizes[0]; ++i)
        ((volatile unsigned char *)input)[i] = 0;
    free(input);
    return rc;
}

static int pin_request(TEEC_Session *s, struct fl_tc_request *r) {
    TEEC_Operation op = {.started = 1, .paramTypes = r->types, .cancel_flag = !!r->started};
    struct fl_tc_param p = r->params[0];
    union {
        struct fl_pin_info info;
        unsigned char events[FL_PIN_EVENT_CAPACITY];
    } local = {.events = {0}};
    TEEC_TempMemoryReference *io = &op.params[0].tmpref;
    bool query = r->command == FL_PIN_GET_EXECUTOR && r->types == TEEC_MEMREF_TEMP_INOUT;
    bool events = r->command == FL_PIN_GET_ALL_TA_EVENTS && r->types == TEEC_MEMREF_TEMP_OUTPUT;
    uint32_t capacity = 0;
    if ((query || events) && !op.cancel_flag) {
        if (p.offset)
            return -22;
        // tzdriver/core/gp_ops.c limits temporary buffers to 1 MiB.
        if (load(&capacity, p.size_addr, sizeof capacity) || capacity > (1u << 20))
            return -14;
        io->size = capacity;
        if (query) {
            // The provider distinguishes short, exact and oversized. Keep
            // the invalid oversized case distinct without marshalling more
            // than the actual stack object. The backend still checks INIT.
            io->buffer = local.events;
            if (capacity > sizeof local.info)
                io->size = sizeof local.info + 1;
            _Static_assert(sizeof local.info + 1 <= sizeof local.events, "PIN query scratch");
            if (capacity == sizeof local.info && load(&local.info, p.buffer, offsetof(struct fl_pin_info, esl)))
                return -14;
        } else {
            if (capacity && !p.buffer)
                return -14;
            io->buffer = capacity ? local.events : NULL;
            if (capacity > sizeof local.events)
                io->size = sizeof local.events;
        }
    }
    // Unknown commands are rejected without copying any guest payload.
    r->result = TEEK_InvokeCommand(s, r->command, &op, &r->origin);
    if ((query || events) && (!r->result || r->result == TEEC_ERROR_SHORT_BUFFER)) {
        if (!r->result && io->size) {
            if (io->size > capacity || io->size > (events ? sizeof local.events : sizeof local.info) ||
                (events && io->size % FL_PIN_EVENT_BYTES))
                return -5;
            if (store(p.buffer, &local, io->size))
                return -14;
        }
        if (store(p.size_addr, &io->size, sizeof io->size))
            return -14;
    }
    return 0;
}

static void log_open_ta_result(const struct fl_tc_file *f, const struct fl_tc_request *r,
                               int param_open, int legacy_rc) {
#ifdef FL_TEE_SIM
    static unsigned open_ta_samples;
    unsigned samples = ++open_ta_samples;
    if (samples <= 16 || !(samples & (samples - 1))) {
        char line[176];
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        snprintf(line, sizeof line,
                 "FL_TC_OPEN_TA pid=%u login=%u types=%x login_setup=%u pkg=%u tlow=%x result=%x origin=%u popen=%d rc=%d samples=%u\n",
                 pid, r->login, r->types, f->login_setup, f->package_len, r->uuid.time_low,
                 r->result, r->origin, param_open, legacy_rc, samples);
        zx_debug_write(line, strlen(line));
    }
#else
    (void)f;
    (void)r;
    (void)param_open;
    (void)legacy_rc;
#endif
}

// Only the simulator's public test app can reach this marshaller.
// Never pass an address from the restricted address space to the backend.
static long send(TEEC_Session *s, struct fl_tc_request *r) {
    TEEC_Operation op = {.started = r->started, .paramTypes = r->types};
    if (r->types != 0 && r->types != 5 && r->types != 6 && r->types != 0x55 && r->types != 0x65)
        return -95;
    uint8_t *buffers = calloc(2, 4096);
    if (!buffers)
        return -12;
    long rc = -14;
    for (unsigned i = 0; i < 2; ++i) {
        unsigned type = (r->types >> (4 * i)) & 15;
        if (!type)
            continue;
        struct fl_tc_param p = r->params[i];
        uint32_t size;
        if (load(&size, p.size_addr, sizeof size))
            goto end;
        if (p.offset || size > 4096 || (size && !p.buffer)) {
            rc = -22;
            goto end;
        }
        void *local = buffers + 4096 * i;
        if (type == TEEC_MEMREF_TEMP_INPUT && size && load(local, p.buffer, size))
            goto end;
        op.params[i].tmpref = (TEEC_TempMemoryReference){local, size};
    }
    r->result = TEEK_InvokeCommand(s, r->command, &op, &r->origin);
    if (!r->result || r->result == TEEC_ERROR_SHORT_BUFFER)
        for (unsigned i = 0; i < 2; ++i) {
            if (((r->types >> (4 * i)) & 15) != TEEC_MEMREF_TEMP_OUTPUT)
                continue;
            TEEC_TempMemoryReference out = op.params[i].tmpref;
            if (!r->result && out.size && store(r->params[i].buffer, out.buffer, out.size))
                goto end;
            if (store(r->params[i].size_addr, &out.size, sizeof out.size))
                goto end;
        }
    rc = 0;
end:
    free(buffers);
    return rc;
}
// Commercial and simulated-loaded TAs use all four GP parameter slots. Buffers
// are heap-allocated scratch copies so no guest pointer reaches the backend.
static long commercial_send(TEEC_Session *s, struct fl_tc_request *r) {
    TEEC_Operation op = {.started = 1, .paramTypes = r->types, .cancel_flag = !!r->started};
    for (unsigned i = 0; i < 4; ++i) {
        unsigned type = (r->types >> (4 * i)) & 15;
        if (type != 0 && type != TEEC_VALUE_INPUT && type != TEEC_VALUE_OUTPUT &&
            type != TEEC_VALUE_INOUT && type != TEEC_MEMREF_TEMP_INPUT &&
            type != TEEC_MEMREF_TEMP_OUTPUT && type != TEEC_MEMREF_TEMP_INOUT)
            return -22;
    }
    enum { MAX_WIRE_BYTES = 8u << 20 };
    uint32_t capacities[4] = {0}, offsets[4] = {0};
    size_t total = 0;
    const size_t align = _Alignof(max_align_t);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned type = (r->types >> (4 * i)) & 15;
        struct fl_tc_param p = r->params[i];
        if (type == TEEC_VALUE_INPUT || type == TEEC_VALUE_INOUT) {
            if (load(&op.params[i].value.a, p.buffer, 4) || load(&op.params[i].value.b, p.offset, 4))
                return -14;
        } else if (type >= TEEC_MEMREF_TEMP_INPUT && type <= TEEC_MEMREF_TEMP_INOUT) {
            if (p.offset || load(&capacities[i], p.size_addr, 4))
                return p.offset ? -22 : -14;
            size_t aligned = (total + align - 1) & ~(align - 1);
            if (capacities[i] > MAX_WIRE_BYTES || aligned > MAX_WIRE_BYTES - capacities[i])
                return -22;
            if (capacities[i] && !p.buffer)
                return -14;
            offsets[i] = (uint32_t)aligned;
            total = aligned + capacities[i];
        }
    }
    unsigned char *scratch = calloc(1, total ? total : 1);
    if (!scratch)
        return -12;
    long err = 0;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned type = (r->types >> (4 * i)) & 15;
        if (type < TEEC_MEMREF_TEMP_INPUT || type > TEEC_MEMREF_TEMP_INOUT)
            continue;
        unsigned char *local = scratch + offsets[i];
        op.params[i].tmpref = (TEEC_TempMemoryReference){local, capacities[i]};
        if ((type == TEEC_MEMREF_TEMP_INPUT || type == TEEC_MEMREF_TEMP_INOUT) && capacities[i] &&
            load(local, r->params[i].buffer, capacities[i])) {
            err = -14;
            goto done;
        }
    }
    r->result = TEEK_InvokeCommand(s, r->command, &op, &r->origin);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned type = (r->types >> (4 * i)) & 15;
        struct fl_tc_param p = r->params[i];
        if (r->result == TEEC_SUCCESS &&
            (type == TEEC_VALUE_OUTPUT || type == TEEC_VALUE_INOUT) &&
            (store(p.buffer, &op.params[i].value.a, 4) || store(p.offset, &op.params[i].value.b, 4))) {
            err = -14;
            goto done;
        }
        if (type == TEEC_MEMREF_TEMP_OUTPUT || type == TEEC_MEMREF_TEMP_INOUT) {
            if (r->result != TEEC_SUCCESS && r->result != TEEC_ERROR_SHORT_BUFFER)
                continue;
            uint32_t returned = op.params[i].tmpref.size;
            uint32_t n = returned < capacities[i] ? returned : capacities[i];
            if (!r->result && n && store(p.buffer, scratch + offsets[i], n)) {
                err = -14;
                goto done;
            }
            if (store(p.size_addr, &returned, 4)) {
                err = -14;
                goto done;
            }
        }
    }
done:
    free(scratch);
    return err;
}

static int commercial_open(struct fl_tc_file *f, TEEC_Session *s, struct fl_tc_request *r) {
    if (r->command != GLOBAL_CMD_ID_OPEN_SESSION || r->session ||
        !!r->file_buffer != !!r->file_size || r->file_size > (8u << 20))
        return -22;
    TEEC_Operation op = {.started = 1, .paramTypes = r->types, .cancel_flag = !!r->started};
    if (r->login != TEEC_LOGIN_IDENTIFY) {
        r->result = TEEC_ERROR_BAD_PARAMETERS;
        r->origin = TEEC_ORIGIN_API;
        return 0;
    }
    r->result = TEEK_OpenSession(&f->ctx, s, &r->uuid, r->login, NULL, &op, &r->origin);
    if (!r->result) {
        for (unsigned i = 0; i < 4; ++i) {
            unsigned type = (r->types >> (4 * i)) & 15;
            if (type != TEEC_VALUE_OUTPUT && type != TEEC_VALUE_INOUT)
                continue;
            if (store(r->params[i].buffer, &op.params[i].value.a, 4) ||
                store(r->params[i].offset, &op.params[i].value.b, 4)) {
                release_slot_session(s);
                return -14;
            }
        }
        r->session = s->session_id;
    }
    return 0;
}

// tzdriver/core/tc_client_driver.c tc_ns_send_cancel_cmd. This ioctl
// reports unsupported asynchronous cancellation in the reply envelope.
// It never looks up a session or touches the operation's parameter buffers.
static long cancel_command(const struct fl_tc_file *f, uintptr_t arg) {
    struct fl_tc_request r;
    if (!arg)
        return -22;
    if (load(&r, arg, sizeof r))
        return -12;
    enum fl_service_kind kind = service_kind(&r.uuid);
    if ((kind && !service_allowed(f, kind)) ||
        (!memcmp(&r.uuid, &fl_pin_uuid, sizeof r.uuid) && !pin_client(f)) ||
        (!memcmp(&r.uuid, &fl_iam_uuid, sizeof r.uuid) && !iam_client(f)))
        return -13;
    r.result = TEEC_ERROR_GENERIC;
    r.origin = TEEC_ORIGIN_COMMS;
    return store(arg, &r, sizeof r) ? -14 : 0;
}

long fl_tc_ioctl(struct fl_tc_file *f, uint32_t cmd, uintptr_t arg) {
#if defined(FL_TEE_SIM) || defined(FL_TEE_GATE_TEST)
retry:
#endif
    if (!f->ctx.dev)
        return -9;
    if (cmd == FL_TC_INFO) {
        // tzdriver wire level, not an assertion of a running TEE OS.
        const uint16_t info[32] = {3, 0};
        return store(arg, info, sizeof info) ? -14 : 0;
    }
    if (!f->privileged && cmd == FL_TC_LOGIN)
        return client_login(f, arg);
    if (!f->privileged && cmd == FL_TC_CANCEL)
        return cancel_command(f, arg);
    if (f->privileged || (cmd != FL_TC_OPEN && cmd != FL_TC_CLOSE && cmd != FL_TC_SEND))
        return -25;
    struct fl_tc_request r;
    if (!arg)
        return -22;
    if (load(&r, arg, sizeof r))
        return -14;
    enum fl_service_kind kind = service_kind(&r.uuid);
    if (kind && !service_allowed(f, kind)) {
        service_sample(kind, cmd, &r, -13);
        return -13;
    }
    bool pin = !memcmp(&r.uuid, &fl_pin_uuid, sizeof r.uuid);
    bool iam = !memcmp(&r.uuid, &fl_iam_uuid, sizeof r.uuid);
    bool commercial = !pin && !iam && kind == FL_NO_SERVICE &&
                      fl_sim_commercial_kind(&r.uuid) != FL_COMM_NONE;
    if ((pin && !pin_client(f)) || (iam && !iam_client(f)))
        return vendor_result(iam, &r, cmd, -13);
    // session_manager.c tc_client_session_ioctl sets COMMS before dispatch.
    // SEND copies the envelope back even on a driver error. CLOSE never does.
    r.origin = TEEC_ORIGIN_COMMS;
    long err = 0;
    int param_open = 0;
    TEEC_Session *s = NULL;
    for (unsigned i = 0; i < FL_TC_MAX_SESSIONS; ++i) {
        TEEC_Session *slot = &f->sessions[i];
        if (cmd == FL_TC_OPEN ? !slot->session_id :
            (r.session && r.session == slot->session_id &&
             !memcmp(&slot->service_id, &r.uuid, sizeof r.uuid))) {
            s = slot;
            break;
        }
    }
#if defined(FL_TEE_SIM) || defined(FL_TEE_GATE_TEST)
    if (tc_busy && s && (s == tc_busy ||
        (cmd == FL_TC_SEND && kind == FL_HUKS && r.command == FL_HUKS_GENERATE_KEY))) {
        // Never wait under the guest gate. The envelope, identity and slot
        // can all change while asleep, so revalidate from the beginning.
#ifdef FL_TEE_SIM
        zx_time_t before = zx_clock_get_monotonic();
#endif
        unlock_guest();
        pthread_mutex_lock(&tc_work);
        pthread_mutex_unlock(&tc_work);
        lock_guest();
#ifdef FL_TEE_SIM
        zx_time_t elapsed = zx_clock_get_monotonic() - before;
        if (elapsed >= 100000000) {
            char line[96];
            snprintf(line, sizeof line, "FL_HUKS_WAIT tid=%u ioctl=%x dt_ms=%ld\n",
                     fl_signal_reader(), cmd, (long)(elapsed / 1000000));
            zx_debug_write(line, strlen(line));
        }
#endif
        goto retry;
    }
#endif
    if (cmd == FL_TC_CLOSE) {
        if (s)
            release_slot_session(s);
        err = s ? 0 : -22;
        if (kind)
            service_sample(kind, cmd, &r, err);
        return (pin || iam) ? vendor_result(iam, &r, cmd, err) : err;
    }
    if (!s)
        err = cmd == FL_TC_OPEN ? -28 : -22;
    // A registered region can be established at open only, never at invoke.
    if (cmd == FL_TC_SEND)
        for (unsigned i = 0; i < 4; ++i)
            if (((r.types >> (4 * i)) & 15) == TEEC_MEMREF_REGISTER_INOUT)
                err = -22;
    if (err)
        goto reply;
    if (kind) {
        err = cmd == FL_TC_OPEN ? service_open(kind, f, s, &r) : service_request(kind, s, &r);
    } else if (pin || iam) {
        err = cmd == FL_TC_OPEN ? vendor_open(f, s, &r, iam) :
              iam ? iam_request(s, &r) : pin_request(s, &r);
    } else if (commercial && cmd == FL_TC_OPEN) {
        err = commercial_open(f, s, &r);
    } else if (cmd == FL_TC_OPEN) {
        // Keep the public test app's invalid-login error at the TC boundary.
        // Successful requests still require the server's explicit test role.
        if (fl_iz_active() && !memcmp(&r.uuid, &fl_tee_test_uuid, sizeof r.uuid) &&
            r.login != TEEC_LOGIN_PUBLIC && !r.types && !r.login_data &&
            !r.file_buffer && !r.file_size) {
            r.result = TEEC_ERROR_NOT_SUPPORTED;
            r.origin = TEEC_ORIGIN_API;
            r.session = 0;
            goto reply;
        }
        if (r.file_size || r.file_buffer || r.login_data || r.types) {
            // session_manager.c check_login_method: parameterized opens on the
            // ns client use TEEC_LOGIN_IDENTIFY; param_types and login mdata are
            // transported to the TEE rather than rejected at ioctl dispatch.
            // Unknown TAs return TEEC_ERROR_ITEM_NOT_FOUND in r.result without
            // reading any untrusted user buffers (simulator open_session).
            if (r.command != GLOBAL_CMD_ID_OPEN_SESSION || r.login != TEEC_LOGIN_IDENTIFY ||
                r.session || !!r.file_buffer != !!r.file_size || r.file_size > (8u << 20)) {
                err = -22;
            } else {
                TEEC_Operation op = {.started = 1, .paramTypes = r.types, .cancel_flag = !!r.started};
                param_open = 1;
                r.result = TEEK_OpenSession(&f->ctx, s, &r.uuid, r.login, NULL, &op, &r.origin);
                r.session = r.result ? 0 : s->session_id;
                if (!r.result)
                    for (unsigned i = 0; i < 4; ++i) {
                        unsigned type = (r.types >> (4 * i)) & 15;
                        if (type != TEEC_VALUE_OUTPUT && type != TEEC_VALUE_INOUT)
                            continue;
                        if (store(r.params[i].buffer, &op.params[i].value.a, 4) ||
                            store(r.params[i].offset, &op.params[i].value.b, 4)) {
                            release_slot_session(s);
                            return -14;
                        }
                    }
#ifdef FL_TEE_SIM
                static unsigned param_open_samples;
                unsigned samples = ++param_open_samples;
                if (samples <= 16 || !(samples & (samples - 1))) {
                    char line[144];
                    unsigned pid, uid, gid;
                    guest_ids(&pid, &uid, &gid);
                    snprintf(line, sizeof line,
                             "FL_TC_PARAM_OPEN pid=%u login=%u types=%x fsize=%u err=%ld result=%x samples=%u\n",
                             pid, r.login, r.types, r.file_size, err, r.result, samples);
                    zx_debug_write(line, strlen(line));
                }
#endif
            }
        } else {
            r.result = TEEK_OpenSession(&f->ctx, s, &r.uuid, r.login, NULL, NULL, &r.origin);
            r.session = r.result ? 0 : s->session_id;
        }
    } else {
        // An authenticated remote OPEN can select an additional UUID
        // registered by teecd in a different process. The matching session
        // and UUID were checked above. Only the test app uses send().
        if (fl_iz_active() && memcmp(&r.uuid, &fl_tee_test_uuid, sizeof r.uuid))
            commercial = true;
        err = commercial ? commercial_send(s, &r) : send(s, &r);
    }
    if (cmd == FL_TC_OPEN && s && r.result && s->session_id)
        release_slot_session(s);
reply:
    // Preserve a previous failure even if the envelope is not writable.
    if (store(arg, &r, sizeof r) && !err && !r.result) {
        if (cmd == FL_TC_OPEN || kind == FL_COMPANION ||
            (iam && cmd == FL_TC_SEND && r.command == FL_IAM_INIT))
            release_slot_session(s);
        err = -14;
    }
    if (kind)
        service_sample(kind, cmd, &r, err);
    if (err)
        return (pin || iam) ? vendor_result(iam, &r, cmd, err) : err;
    // tzdriver/core/gp_ops.c:1250 returns positive EFAULT for a TA error so
    // libteec_vendor reads r.result and r.origin from the envelope instead of
    // collapsing -EIO into TEEC_ERROR_GENERIC. The simulator test UUID and nil
    // UUID keep the -EIO test ABI pinned by host and userboot tests.
    if (pin || iam)
        return vendor_result(iam, &r, cmd, r.result ? 14 : 0);
    if (commercial)
        return r.result ? 14 : 0;
    if (cmd == FL_TC_OPEN && r.result) {
        static const TEEC_UUID nil_uuid;
        bool legacy_envelope = !memcmp(&r.uuid, &fl_tee_test_uuid, sizeof r.uuid) ||
                               !memcmp(&r.uuid, &nil_uuid, sizeof nil_uuid);
        int open_rc = (kind || param_open || !legacy_envelope) ? 14 : -5;
        log_open_ta_result(f, &r, param_open, open_rc);
        return open_rc;
    }
    return r.result ? (kind || param_open ? 14 : -5) : 0;
}
