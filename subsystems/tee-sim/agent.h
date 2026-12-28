// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "client.h"
#ifdef __Fuchsia__
#include <zircon/types.h>
#else
typedef uint32_t zx_handle_t, zx_signals_t, zx_rights_t;
typedef int32_t zx_status_t;
typedef int64_t zx_time_t;
#endif
#define FL_TC_WAIT 0xc0047405u
#define FL_TC_RESPOND 0xc0047406u
#define FL_TC_REGISTER 0xc0107407u
#define FL_TC_UNREGISTER 0xc0047408u
#define FL_TC_SYNC_TIME 0xc0087411u
struct fl_tc_time { uint32_t seconds, millis; };
_Static_assert(sizeof(struct fl_tc_time) == 8, "tc_ns_client_time");
int fl_agent_wall_ms(const struct fl_tc_file *, uint64_t *);
#define FL_TC_FS_SIZE 0xc0047423u
struct fl_tc_registration {
    uint32_t id, size;
    uintptr_t buffer;
};
// Serialized by the runner's guest gate. Drop the gate only for the wait.
long fl_agent_control(struct fl_tc_file *, unsigned, uintptr_t, zx_handle_t,
                      void (*release)(void), void (*acquire)(void));
void fl_agent_cleanup(struct fl_tc_file *);
int fl_agent_post(uint32_t, const void *, size_t);
int fl_agent_collect(uint32_t, void *, size_t);

#define FL_TC_SET_NATIVE_ID 0xc0047412u
#define FL_TC_LOAD_APP 0xc0247409u
struct fl_tc_secfile {
    uint32_t type, size;
    int32_t error;
    uint8_t uuid[16];
    uint32_t addr_low, addr_high;
};
_Static_assert(sizeof(struct fl_tc_secfile) == 36 &&
               offsetof(struct fl_tc_secfile, addr_low) == 28, "load_secfile_ioctl_struct");
