// SPDX-License-Identifier: GPL-2.0-only
// Like binder_transaction's from_parent walk. These addresses belong to
// the supervisor transport and are never copied to a guest parcel.
#define ROUTE_DEPTH 16
struct hop {
    unsigned pid, endpoint;
};
struct route {
    unsigned count;
    struct hop hops[ROUTE_DEPTH];
};
static unsigned callback_endpoint(const struct route *r, unsigned target) {
    for (unsigned i = r->count; i; i--)
        if (r->hops[i - 1].pid == target)
            return r->hops[i - 1].endpoint;
    return 0;
}
static int extend_route(struct route *out, const struct route *parent, unsigned pid,
                        unsigned endpoint) {
    if (parent->count >= ROUTE_DEPTH || !pid || !endpoint)
        return -22;
    *out = *parent;
    out->hops[out->count++] = (struct hop){pid, endpoint};
    return 0;
}
static int valid_route(const struct route *r, unsigned pid, unsigned endpoint) {
    return r->count && r->count <= ROUTE_DEPTH && endpoint && r->hops[r->count - 1].pid == pid &&
           r->hops[r->count - 1].endpoint == endpoint;
}
