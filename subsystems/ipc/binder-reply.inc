// SPDX-License-Identifier: GPL-2.0-only
// The Linux binder_thread transaction stack has private replies. Keep their
// Zircon endpoints separate from named process inboxes and published VMOs.
// Only the opaque route number crosses the supervisor wire.
enum { HUB_BINDER_REPLY = -52, HUB_BINDER_REPLY_LOOKUP = -53, REPLY_BUCKETS = 256 };
struct binder_reply_result { unsigned txid; int status; };
struct reply_route {
    uint64_t key;
    zx_handle_t sender;
    struct reply_route *next;
};
static struct reply_route *reply_routes[REPLY_BUCKETS];
static uint32_t reply_generation;
static zx_handle_t reply_port;
static mtx_t reply_gate;

static int reply_errno(int rc) {
    switch (rc) {
    case 0: return 0;
    case ZX_ERR_NO_MEMORY: return -ENOMEM;
    case ZX_ERR_NO_RESOURCES: return -ENOSPC;
    case ZX_ERR_TIMED_OUT: return -ETIMEDOUT;
    case ZX_ERR_PEER_CLOSED: return -EPIPE;
    default: return -EIO;
    }
}

// Registry and notification consumer hold reply_gate. Closing a socket
// invalidates the route; even an already queued signal for an old generation
// cannot remove a later entry with the same id.
static struct reply_route **reply_link(unsigned id) {
    struct reply_route **link = &reply_routes[id % REPLY_BUCKETS];
    while (*link && (unsigned)(*link)->key != id)
        link = &(*link)->next;
    return link;
}
static void reply_drop(struct reply_route **link) {
    struct reply_route *dead = *link;
    *link = dead->next;
    zx_handle_close(dead->sender);
    free(dead);
}
static void reply_retire(uint64_t key) {
    struct reply_route **link = reply_link((unsigned)key);
    if (*link && (*link)->key == key)
        reply_drop(link);
}
static int reply_events(void *unused) {
    (void)unused;
    zx_port_packet_t packet;
    while (!zx_port_wait(reply_port, ZX_TIME_INFINITE, &packet)) {
        if (packet.status || !(packet.signal.observed & ZX_SOCKET_PEER_CLOSED))
            continue;
        mtx_lock(&reply_gate);
        reply_retire(packet.key);
        mtx_unlock(&reply_gate);
    }
    // A failed port can no longer reap owners. Wake pending readers, then
    // let the next registration establish a fresh port.
    mtx_lock(&reply_gate);
    for (unsigned i = 0; i < REPLY_BUCKETS; ++i)
        while (reply_routes[i])
            reply_drop(&reply_routes[i]);
    zx_handle_close(reply_port);
    reply_port = 0;
    mtx_unlock(&reply_gate);
    return 0;
}

static int binder_reply_open(unsigned id, int lookup, zx_handle_t *out) {
    *out = 0;
    if (!id)
        return -EINVAL;
    struct reply_route **link = reply_link(id);
    if (*link) {
        int status = zx_object_wait_one((*link)->sender, ZX_SOCKET_PEER_CLOSED, 0, NULL);
        if (!status) {
            reply_drop(link);
            // A colliding route may now occupy *link. Never return its
            // sender when a caller asks for the old generation.
            if (lookup)
                return -ENOENT;
            link = reply_link(id);
        } else if (status != ZX_ERR_TIMED_OUT)
            return reply_errno(status);
    }
    if (lookup)
        return *link ? reply_errno(zx_handle_duplicate((*link)->sender, ZX_RIGHT_SAME_RIGHTS, out))
                     : -ENOENT;
    if (*link)
        return -EEXIST;
    if (!reply_port) {
        int rc = zx_port_create(0, &reply_port);
        if (rc)
            return reply_errno(rc);
        thrd_t t;
        if (thrd_create(&t, reply_events, NULL) != thrd_success) {
            zx_handle_close(reply_port);
            reply_port = 0;
            return -EAGAIN;
        }
        thrd_detach(t);
    }
    struct reply_route *route = malloc(sizeof *route);
    if (!route)
        return -ENOMEM;
    zx_handle_t sender = 0, receiver = 0;
    int rc = zx_socket_create(ZX_SOCKET_DATAGRAM, &sender, &receiver);
    if (rc) {
        free(route);
        return reply_errno(rc);
    }
    uint64_t key = ((uint64_t)++reply_generation << 32) | id;
    rc = zx_object_wait_async(sender, reply_port, key, ZX_SOCKET_PEER_CLOSED, 0);
    if (rc) {
        zx_handle_close(sender);
        zx_handle_close(receiver);
        free(route);
        return reply_errno(rc);
    }
    *route = (struct reply_route){key, sender, NULL};
    *link = route;
    *out = receiver;
    return 0;
}
