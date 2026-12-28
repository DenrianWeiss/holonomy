// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "iz.h"
#include <string.h>
#include <zircon/syscalls.h>
enum {
    IZ_INIT = 1,
    IZ_FINI,
    IZ_OPEN,
    IZ_CLOSE,
    IZ_INVOKE,
    IZ_FBEX_CREATE,
    IZ_FBEX_LOCK,
    IZ_REGISTER_UUID,
    IZ_VERSION = 1,
    IZ_INLINE = 4096,
    IZ_MAX = 8 << 20
};
struct iz_header {
    uint32_t txid, version, verb, context, session, command;
    TEEC_UUID uuid;
    uint32_t present, started, cancel, types;
    struct {
        uint32_t a, b, size;
    } p[4];
    uint32_t result, origin;
};
_Static_assert(sizeof(struct iz_header) == 112, "wire v1");
struct iz_packet {
    struct iz_header h;
    unsigned char data[IZ_INLINE];
};
static inline unsigned kind(const struct iz_header *h, int i) { return h->types >> (4 * i) & 15; }
static inline int layout(const struct iz_header *h, size_t off[4], size_t *total) {
    if (h->version != IZ_VERSION || h->types >> 16 || h->cancel > 1 || h->present > 1 ||
        (!h->present && (h->types || h->cancel || h->started)))
        return -1;
    *total = 0;
    for (int i = 0; i < 4; i++) {
        unsigned t = kind(h, i), n = h->p[i].size;
        if (t == 4 || t > 7 || (t < 5 && n) || n > IZ_MAX - *total)
            return -1;
        off[i] = *total;
        *total += (n + 7u) & ~7u;
    }
    return 0;
}
static inline void wipe(void *p, size_t n) {
    volatile unsigned char *s = p;
    while (n--)
        *s++ = 0;
}
