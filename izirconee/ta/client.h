// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"

// drivers/platform_drivers/tzdriver/tc_ns_client.h, ARM64 little endian.
// The split address fields are adjacent low/high words in the wire structure.
struct fl_tc_param { uint64_t buffer, offset, size_addr; };
struct fl_tc_request {
    TEEC_UUID uuid;
    uint32_t session, command, result, origin, login, login_data;
    struct fl_tc_param params[4];
    uint32_t types;
    uint8_t started, padding[3];
    uint32_t calling_pid, file_size;
    uint64_t file_buffer;
};
_Static_assert(sizeof(struct fl_tc_request) == 160 &&
               offsetof(struct fl_tc_request, types) == 136, "tc_ns_client_context");
#define FL_TC_OPEN  0x40a07401u
#define FL_TC_CLOSE 0xc0a07402u
#define FL_TC_SEND  0xc0a07403u
#define FL_TC_CANCEL 0xc0a0740du
#define FL_TC_LOGIN 0xc004740eu
#define FL_TC_INFO  0xc040741au
#define FL_TC_MAX_SESSIONS 32
struct fl_tc_file {
    TEEC_Context ctx;
    TEEC_Session sessions[FL_TC_MAX_SESSIONS];
    // Guest wall time only, scoped to this open private device.
    uint64_t wall_ms;
    int64_t sampled_ns;
    bool clock_set, privileged, login_setup, imported;
    // Shape of the daemon's submission only. Never used as an identity.
    uint16_t package_len, public_key_len;
};
// Only shape metadata crosses a supervisor channel. No pointers, credentials,
// live sessions or private device state can be transferred.
struct fl_tc_handoff { uint16_t package_len, public_key_len; };
int fl_tc_export(const struct fl_tc_file *, struct fl_tc_handoff *);
int fl_tc_import(struct fl_tc_file *, const struct fl_tc_handoff *);
int fl_tc_open(struct fl_tc_file *, bool);
void fl_tc_close(struct fl_tc_file *);
long fl_tc_ioctl(struct fl_tc_file *, uint32_t, uintptr_t);
