// SPDX-License-Identifier: GPL-2.0-only
// One index per object/cookie pair. The lower 16 bits on the wire are
// stable for the owner lifetime. Sorting moves the index, never the id.
// All access is serialized by the guest gate, including looper teardown.
struct async_lane {
    struct async_packet *head, *tail;
    unsigned busy;
};
struct export_node {
    struct async_lane lane;
    struct flat object;
    uint32_t live[2];
    uint16_t next, release_next;
    unsigned char dropping, pins, queued;
    unsigned char announced, awaiting;
};
static struct export_node *exports;
static uint16_t *export_order;
static unsigned local_count, export_capacity;

static unsigned export_position(uint64_t ptr, uint64_t cookie) {
    unsigned lo = 0, hi = local_count;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        const struct flat *f = &exports[export_order[mid]].object;
        if (f->object < ptr || (f->object == ptr && f->cookie < cookie))
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
static unsigned export_lookup(uint64_t ptr, uint64_t cookie, unsigned *pos) {
    *pos = export_position(ptr, cookie);
    if (*pos == local_count)
        return 0;
    unsigned id = export_order[*pos];
    const struct flat *f = &exports[id].object;
    return f->object == ptr && f->cookie == cookie ? id : 0;
}
static int export_node_id(struct flat *f, unsigned *id) {
    unsigned pos;
    *id = export_lookup(f->object, f->cookie, &pos);
    if (*id) {
        // Never upgrade accept-fds or security-context flags on re-export.
        f->flags = exports[*id].object.flags;
        return 0;
    }
    if (local_count == UINT16_MAX)
        return -ENOSPC;
    if (local_count + 1 >= export_capacity) {
        unsigned next = export_capacity ? export_capacity * 2 : 64;
        struct export_node *nodes = realloc(exports, next * sizeof *nodes);
        if (!nodes)
            return -ENOMEM;
        exports = nodes;
        uint16_t *order = realloc(export_order, next * sizeof *order);
        if (!order)
            return -ENOMEM;
        export_order = order;
        export_capacity = next;
    }
    memmove(export_order + pos + 1, export_order + pos, (local_count - pos) * sizeof *export_order);
    *id = ++local_count;
    export_order[pos] = *id;
    exports[*id] = (struct export_node){.object = *f};
    return 0;
}
