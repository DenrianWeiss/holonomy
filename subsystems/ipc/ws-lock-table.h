// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "../fuchsia-extension/ranges.h"
// Called with wsfile_gate held. Object identity survives rename/unlink. A
// registry endpoint owns its POSIX locks and its individual OFD lock owners.
struct ws_owner { unsigned channel, pid, description; };
struct ws_table {
    struct lock_list list;
    struct ws_owner owners[MAX_LOCKS];
};
static void ws_disconnect(struct ws_table *t, unsigned channel) {
    unsigned n = 0;
    for (unsigned i = 0; i < t->list.count; ++i) {
        struct record_lock r = t->list.locks[i];
        if (t->owners[r.owner].channel != channel)
            t->list.locks[n++] = r;
    }
    t->list.count = n;
    for (unsigned i = 0; i < MAX_LOCKS; ++i)
        if (t->owners[i].channel == channel)
            t->owners[i].channel = 0;
}
static int ws_range(struct ws_table *t, struct ws_owner owner, int query, struct record_lock *r) {
    int id = -1, free_id = -1;
    for (int i = 0; i < MAX_LOCKS; ++i) {
        struct ws_owner *p = &t->owners[i];
        if (!p->channel && free_id < 0)
            free_id = i;
        if (p->channel == owner.channel && p->description == owner.description) {
            id = i;
            break;
        }
    }
    r->owner = id;
    if (query) {
        const struct record_lock *hit = conflict(&t->list, *r);
        if (hit) {
            *r = *hit;
            struct ws_owner p = t->owners[r->owner];
            r->owner = p.description ? -1 : (int)p.pid;
        } else
            r->type = 2;
        return 0;
    }
    if (id < 0) {
        if (r->type == 2)
            return 0;
        if (free_id < 0)
            return -37;
        r->owner = id = free_id;
        t->owners[id] = owner;
    }
    int rc = update_ranges(&t->list, *r);
    if (rc || r->type == 2) {
        for (unsigned i = 0; i < t->list.count; ++i)
            if (t->list.locks[i].owner == id)
                return rc;
        t->owners[id].channel = 0;
    }
    return rc;
}
