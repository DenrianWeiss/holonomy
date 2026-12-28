// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
// OpenHarmony interfaces/inner_api/utils/osal_sysevent.h. Only these fields
// cross the SBUF_RAW boundary. A token is a serial, never a host address.
enum { HK_POWER = 1, HK_MODULE = 2, HK_SUSPEND = 0, HK_OFF, HK_RESUME, HK_ON,
       HK_INSTALL = 0, HK_REMOVE, HK_LIMIT = 100, HK_WAITS = 16, HK_ID = 0xfade };
struct hk_event {
    uint64_t cls, token;
    uint32_t id, reserved;
    char name[128];
};
_Static_assert(__builtin_offsetof(struct hk_event, name) == 24, "HdfSysEvent ARM64");
struct hk_queue {
    struct hk_event entries[HK_LIMIT];
    unsigned head, count, reserved;
};
static inline int hk_sync(const struct hk_event *e) {
    return e->cls == HK_MODULE || e->id == HK_SUSPEND || e->id == HK_OFF;
}
static inline int hk_valid(const struct hk_event *e) {
    if (e->cls == HK_POWER)
        return !e->name[0] && e->id <= HK_ON;
    if (e->cls != HK_MODULE || !e->name[0] || e->id > HK_REMOVE)
        return 0;
    for (unsigned i = 0; i < sizeof e->name; ++i) {
        unsigned char c = e->name[i];
        if (!c)
            return 1;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return 0;
}
static inline uint64_t hk_push(struct hk_queue *q, const struct hk_event *e) {
    uint64_t lost = 0;
    if (q->count == HK_LIMIT) {
        unsigned slot = (q->head + q->reserved) % HK_LIMIT;
        lost = q->entries[slot].token;
        // A pending copyout must retain its exact payload until COMMIT.
        if (q->reserved)
            q->entries[slot] = q->entries[q->head];
        q->head = (q->head + 1) % HK_LIMIT;
        --q->count;
    }
    q->entries[(q->head + q->count++) % HK_LIMIT] = *e;
    return lost;
}
static inline int hk_peek(struct hk_queue *q, struct hk_event *out) {
    if (!q->count)
        return -207;
    *out = q->entries[q->head];
    q->reserved = 1;
    return 0;
}
static inline int hk_commit(struct hk_queue *q) {
    if (!q->reserved)
        return -22;
    q->head = (q->head + 1) % HK_LIMIT;
    --q->count;
    q->reserved = 0;
    return 0;
}
