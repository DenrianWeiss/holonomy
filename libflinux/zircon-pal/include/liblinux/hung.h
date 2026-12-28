// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
// Huawei arch/liblinux/include/liblinux/pal.h
#define FL_PAL_FUTEX_TIMEDOUT_DETECT 2UL
int fl_pal_hung_timeout(uint32_t seconds);
static inline int64_t fl_pal_hung_due(int64_t start, uint32_t seconds) {
    int64_t delta = (int64_t)seconds * 1000000000;
    if (!seconds || start < 0 || start > INT64_MAX - delta)
        return INT64_MAX;
    return start + delta;
}

// All list operations are serialized by the PAL monitor lock.
struct hung_wait {
    struct hung_wait *next, *prev;
    int64_t start;
    int reported;
};
static inline int fl_pal_hung_push(struct hung_wait **head, struct hung_wait *item,
                                   int64_t start, uint32_t seconds, int64_t *next) {
    *item = (struct hung_wait){.next = *head, .start = start};
    if (*head)
        (*head)->prev = item;
    *head = item;
    int64_t due = fl_pal_hung_due(start, seconds);
    if (due >= *next)
        return 0;
    *next = due;
    return 1;
}
static inline void fl_pal_hung_pop(struct hung_wait **head, struct hung_wait *item) {
    if (item->next)
        item->next->prev = item->prev;
    if (item->prev)
        item->prev->next = item->next;
    else
        *head = item->next;
}
static inline unsigned fl_pal_hung_scan(struct hung_wait *head, uint32_t seconds,
                                        int64_t now, int64_t *next) {
    unsigned missed = 0;
    *next = INT64_MAX;
    for (struct hung_wait *p = head; seconds && p; p = p->next) {
        if (p->reported)
            continue;
        int64_t due = fl_pal_hung_due(p->start, seconds);
        if (due == INT64_MAX)
            continue;
        if (now >= due) {
            p->reported = 1;
            ++missed;
        } else if (due < *next)
            *next = due;
    }
    return missed;
}
