// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <string.h>

// VOL_AL00 libinstalls.z.so 0x141750..758 initializes the entire request,
// 0x14189c..924 decodes pairs of hexadecimal digits into bytes 4..11.
// 0x141c08..18 submits _IOW(0xf5,84,12). No encryption modes are specified.
#define FL_EL5_SET_POLICY 0x400cf554u
#define FL_EL5_ENOKEY 126 /* Linux ABI, also used by host tests on Darwin */
struct el5_policy {
    uint8_t reserved[4];
    uint8_t id[8];
};
_Static_assert(sizeof(struct el5_policy) == 12, "EL5 directory policy");

static inline int el5_validate(const struct el5_policy *p) {
    static const struct el5_policy empty = {0};
    if (memcmp(p->reserved, empty.reserved, sizeof p->reserved))
        return -EINVAL;
    // An empty identifier cannot name an authorized test key.
    if (!memcmp(p->id, empty.id, sizeof p->id))
        return -FL_EL5_ENOKEY;
    return 0;
}
