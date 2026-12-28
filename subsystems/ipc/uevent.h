// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <errno.h>
enum { UE_OPEN, UE_BIND, UE_SET, UE_GET, UE_RECV, UE_NAME, UE_TRIGGER };
struct ue_command { unsigned op, key, value; };
struct ue_state { unsigned port, groups, allocated, options, error, rcvbuf, passcred; };
// Huawei 6.6 af_netlink.c has at least 32 groups even for KOBJECT_UEVENT.
static inline int ue_option(struct ue_state *s, unsigned key, unsigned value) {
    if (key == 1 || key == 2) {
        if (!value || value > 32)
            return -EINVAL;
        unsigned bit = 1u << (value - 1);
        s->allocated = 1;
        s->groups = key == 1 ? s->groups | bit : s->groups & ~bit;
    } else if (key == 3 || key == 4 || key == 5 || key == 8 || key == 10 || key == 11 || key == 12) {
        unsigned bit = 1u << key;
        s->options = value ? s->options | bit : s->options & ~bit;
        if (key == 5 && value && s->error == ENOBUFS)
            s->error = 0;
    } else if (key == 0x10008)
        s->rcvbuf = value;
    else if (key == 0x10010)
        s->passcred = !!value;
    else
        return -ENOPROTOOPT;
    return 0;
}
