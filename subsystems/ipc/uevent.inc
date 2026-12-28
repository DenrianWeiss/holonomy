// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/power-uevent.h"
// One native kernel receiver for this guest netns. The supervisor owns
// the send endpoints. A subscription follows the open description across
// dup and fork, independent of the registry channel which created it.
enum { HUB_UEVENT = -17 };
struct ue_link {
    struct ue_link *next;
    struct ue_state state;
    zx_handle_t socket;
    zx_koid_t client;
    char owner[128];
};
static struct ue_link *ue_links;
static mtx_t ue_gate;
static int ue_running;
static unsigned ue_rover = UINT32_MAX;
static void ue_reap(void) {
    struct ue_link **p = &ue_links;
    while (*p) {
        struct ue_link *l = *p;
        if (zx_object_wait_one(l->socket, ZX_SOCKET_PEER_CLOSED, 0, NULL) == ZX_OK) {
            *p = l->next;
            zx_handle_close(l->socket);
            free(l);
        } else
            p = &l->next;
    }
}
static void ue_broadcast_locked(const void *data, size_t len, unsigned error) {
    for (struct ue_link *l = ue_links; l; l = l->next) {
        struct ue_state *s = &l->state;
        if (!(s->groups & 1))
            continue;
        size_t written = 0;
        zx_info_socket_t info;
        if (error || zx_object_get_info(l->socket, ZX_INFO_SOCKET, &info, sizeof info, NULL, NULL) ||
            (info.tx_buf_size && info.tx_buf_size + len > s->rcvbuf) ||
            zx_socket_write(l->socket, 0, data, len, &written) || written != len) {
            if (error && error != ENOBUFS)
                s->error = error;
            else if (!s->error && !(s->options & (1u << 5)))
                s->error = ENOBUFS;
        }
    }
}
static void ue_broadcast(const void *data, size_t len, unsigned error) {
    mtx_lock(&ue_gate);
    ue_broadcast_locked(data, len, error);
    mtx_unlock(&ue_gate);
}
static struct fl_supply_events ue_supplies;
static int ue_trigger(const unsigned *ids, const char *domain, unsigned index, unsigned action) {
    if (!fl_supply_writer(ids[0], ids[1], domain))
        return -EACCES;
    struct fl_supply_event event;
    mtx_lock(&ue_gate);
    int rc = fl_power_trigger(&ue_supplies, index, action, &event);
    if (!rc)
        ue_broadcast_locked(event.data, event.size, 0);
    mtx_unlock(&ue_gate);
    return rc;
}
static int ue_forward(const void *data, size_t capacity, long n) {
    if (n == -EAGAIN || n == -ETIMEDOUT)
        return 0;
    if (n > 0 && (size_t)n <= capacity)
        ue_broadcast(data, n, 0);
    else if (n == -ENOBUFS || n == -EMSGSIZE)
        ue_broadcast(NULL, 0, ENOBUFS);
    else if (n != -EPROTO) {
        ue_broadcast(NULL, 0, EIO);
        return 0;
    }
    return 1;
}
static int ue_worker(void *unused) {
    (void)unused;
    static const unsigned timeout_sleep_ms[] = {40, 80, 160, 320, 500};
    unsigned timeouts = 0;
    mtx_lock(&ue_gate);
    fl_power_events_sample(&ue_supplies);
    mtx_unlock(&ue_gate);
    zx_time_t next = zx_deadline_after(1000000000);
    for (;;) {
        mtx_lock(&ue_gate);
        ue_reap();
        if (!ue_links) {
            volume_op(19, 1, 0, NULL, 0);
            ue_running = 0;
            mtx_unlock(&ue_gate);
            return 0;
        }
        mtx_unlock(&ue_gate);
        for (unsigned j = 0; j < 32; ++j) {
            unsigned char data[FL_VOLUME_MAX_IO];
            long n = volume_op(18, 1, 0, data, sizeof data);
            if (n == -ETIMEDOUT)
                timeouts++;
            else
                timeouts = 0;
            if (!ue_forward(data, sizeof data, n))
                break;
        }
        if (zx_clock_get_monotonic() >= next) {
            mtx_lock(&ue_gate);
            uint64_t serial = ue_supplies.serial;
            fl_power_events_sample(&ue_supplies);
            for (unsigned i = 0; i < FL_SUPPLY_COUNT; ++i) {
                const struct fl_supply_event *e = &ue_supplies.source[i];
                if (e->sequence > serial)
                    ue_broadcast_locked(e->data, e->size, 0);
            }
            mtx_unlock(&ue_gate);
            next = zx_deadline_after(1000000000);
        }
        unsigned sleep_ms = timeouts ?
            timeout_sleep_ms[timeouts > 5 ? 4 : timeouts - 1] : 20;
        zx_nanosleep(zx_deadline_after((int64_t)sleep_ms * 1000000));
    }
}
static int ue_open_link(const char *owner, zx_handle_t *rx) {
    struct ue_link *l = calloc(1, sizeof *l);
    if (!l)
        return -ENOMEM;
    int rc = -ENOMEM;
    if (zx_socket_create(ZX_SOCKET_DATAGRAM, &l->socket, rx))
        goto fail;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(*rx, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        goto fail;
    if (!ue_running) {
        unsigned port = 0;
        rc = volume_op(17, 1, 0, &port, sizeof port);
        if (rc)
            goto fail;
        thrd_t t;
        if (thrd_create(&t, ue_worker, NULL) != thrd_success) {
            volume_op(19, 1, 0, NULL, 0);
            rc = -ENOMEM;
            goto fail;
        }
        thrd_detach(t);
        ue_running = 1;
    }
    l->client = info.koid;
    l->state.rcvbuf = 212992;
    strcpy(l->owner, owner);
    l->next = ue_links;
    ue_links = l;
    return 0;
fail:
    if (l->socket)
        zx_handle_close(l->socket);
    if (*rx)
        zx_handle_close(*rx);
    *rx = 0;
    free(l);
    return rc;
}
static int ue_used(unsigned port) {
    for (struct ue_link *l = ue_links; l; l = l->next)
        if (l->state.port == port)
            return 1;
    return 0;
}
static int ue_bind_link(struct ue_state *s, unsigned pid, unsigned port, unsigned groups) {
    if (s->port && s->port != port)
        return -EINVAL;
    if (!s->port) {
        if (port && ue_used(port))
            return -EADDRINUSE;
        if (!port) {
            port = pid;
            while (ue_used(port)) {
                if (ue_rover < 0x80000000u || ue_rover > UINT32_MAX - 1024)
                    ue_rover = UINT32_MAX - 1024;
                port = ue_rover--;
            }
        }
        s->port = port;
    }
    s->allocated |= !!groups;
    s->groups = groups;
    return 0;
}
struct ue_reply { unsigned txid; int status; struct ue_state state; };
static void reply_uevent(zx_handle_t server, const struct request *req, zx_handle_t proof) {
    struct ue_reply reply = {.txid = req->txid, .status = -EACCES};
    zx_handle_t rx = 0;
    struct ue_command c;
    memcpy(&c, req->path, sizeof c);
    const struct peer_info *peer = &req->peer;
    const char *domain = peer->domain;
    static const char *const perms[] = {"create", "bind", "setopt", "getopt", "read", "getattr"};
    if (volume_channel && !proof && !domain[127] && c.op == UE_TRIGGER)
        reply.status = ue_trigger(peer->ids, domain, c.key, c.value);
    else if (volume_channel && peer->ids[0] && !domain[127] && c.op <= UE_NAME) {
        mtx_lock(&ue_gate);
        if (c.op == UE_OPEN || c.op == UE_BIND)
            ue_reap();
        zx_info_handle_basic_t info;
        struct ue_link *l = NULL;
        if (proof && !zx_object_get_info(proof, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
            for (l = ue_links; l && l->client != info.koid; l = l->next) {}
        int opening = c.op == UE_OPEN && !proof;
        if (opening || (l && c.op != UE_OPEN)) {
            const char *owner = opening ? domain : l->owner;
            int early = peer->ids[0] == 1 && !peer->ids[1] && !domain[0] && !owner[0];
            if (early || security_uevent_socket(domain, owner, perms[c.op])) {
                if (opening)
                    reply.status = ue_open_link(domain, &rx);
                else {
                    struct ue_state *s = &l->state;
                    reply.status = c.op == UE_BIND ? ue_bind_link(s, peer->ids[0], c.key, c.value) :
                                   c.op == UE_SET ? ue_option(s, c.key, c.value) : 0;
                    reply.state = *s;
                    if ((c.op == UE_RECV && !c.key) || (c.op == UE_GET && c.key == 0x10004))
                        s->error = 0;
                }
            }
        }
        mtx_unlock(&ue_gate);
    }
    if (proof)
        zx_handle_close(proof);
    zx_channel_write(server, 0, &reply, sizeof reply, &rx, rx ? 1 : 0);
}
int hub_uevent(struct ue_command cmd, zx_handle_t *socket, struct ue_state *state) {
    if (!registry || !socket || !state)
        return -EINVAL;
    struct request req = {.bind = HUB_UEVENT};
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    if (strlen(guest_domain()) >= sizeof req.peer.domain)
        return -EACCES;
    strcpy(req.peer.domain, guest_domain());
    memcpy(req.path, &cmd, sizeof cmd);
    struct ue_reply reply;
    unsigned bytes, handles;
    zx_handle_t h = 0, proof = 0;
    if (cmd.op != UE_OPEN && cmd.op != UE_TRIGGER && zx_handle_duplicate(*socket, ZX_RIGHT_SAME_RIGHTS, &proof))
        return -EBADF;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
        .wr_handles = &proof, .wr_num_handles = !!proof,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply, .rd_handles = &h, .rd_num_handles = 1};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (bytes != sizeof reply || handles != (unsigned)(!reply.status && cmd.op == UE_OPEN)) {
        if (h)
            zx_handle_close(h);
        return -EIO;
    }
    if (!reply.status) {
        *state = reply.state;
        if (h)
            *socket = h;
    }
    return reply.status;
}
