#pragma once
#include <stdint.h>
// POSIX locks belong to a process, unlike flock's open file descriptions.
// Ranges include both endpoints. A zero length extends through future EOF.
struct record_lock {
    const void *file;
    uint64_t first, last;
    int type, owner;
};
#define MAX_LOCKS 1024
struct lock_list {
    unsigned count;
    struct record_lock locks[MAX_LOCKS];
};
static int overlap(const struct record_lock *a, const struct record_lock *b) {
    return a->file == b->file && a->first <= b->last && b->first <= a->last;
}
static const struct record_lock *conflict(const struct lock_list *list, struct record_lock req) {
    for (unsigned i = 0; i < list->count; i++) {
        const struct record_lock *r = list->locks + i;
        if (req.owner != r->owner && req.type != 2 && (r->type || req.type) && overlap(r, &req))
            return r;
    }
    return 0;
}
static int update_ranges(struct lock_list *list, struct record_lock req) {
    if (conflict(list, req))
        return -11;
    // Keep each owner's ranges disjoint, coalescing touching locks of
    // equal type. No two existing equal-type neighbours already touch,
    // so a single pass includes all neighbours of the original request.
    if (req.type != 2) {
        for (unsigned i = 0; i < list->count; ++i) {
            const struct record_lock *r = &list->locks[i];
            if (r->owner != req.owner || r->file != req.file || r->type != req.type ||
                r->last + 1 < req.first || req.last + 1 < r->first)
                continue;
            if (r->first < req.first)
                req.first = r->first;
            if (r->last > req.last)
                req.last = r->last;
        }
    }

    // Preflight before changing anything. A replacement may split one
    // existing interval, even when the operation is an unlock.
    unsigned count = list->count + (req.type != 2);
    for (unsigned i = 0; i < list->count; ++i) {
        const struct record_lock *r = &list->locks[i];
        if (r->owner == req.owner && overlap(r, &req)) {
            --count;
            count += (r->first < req.first) + (r->last > req.last);
        }
    }
    if (count > MAX_LOCKS)
        return -37;

    // Compact in place and defer the sole possible split until the end.
    // A complete lock_list on the syscall stack would consume 32 KiB.
    struct record_lock tail = {0};
    unsigned used = 0;
    for (unsigned i = 0; i < list->count; ++i) {
        struct record_lock r = list->locks[i];
        if (r.owner != req.owner || !overlap(&r, &req)) {
            list->locks[used++] = r;
            continue;
        }
        if (r.first < req.first) {
            list->locks[used] = r;
            list->locks[used++].last = req.first - 1;
        }
        if (r.last > req.last) {
            tail = r;
            tail.first = req.last + 1;
        }
    }
    if (tail.first)
        list->locks[used++] = tail;
    if (req.type != 2)
        list->locks[used++] = req;
    list->count = used;
    return 0;
}
