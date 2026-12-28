// SPDX-License-Identifier: GPL-2.0-only
#include "qos-route.h"
enum { HUB_QOS_REGISTER = -81, HUB_QOS_SEND = -82 };
struct qos_endpoint { zx_handle_t owner, tx; unsigned generation; };
static struct qos_endpoint qos_endpoints[FL_PID_LIMIT];
// The hub only forwards, never waits for a target while serving its caller.
// A one-shot reply channel avoids txid collisions and handles target death.
static void qos_route(zx_handle_t server, struct directory_peer *client,
                      const struct request *req, zx_handle_t h, unsigned *bound) {
    struct qos_remote m;
    memcpy(&m, req->path, sizeof m);
    int rc = -EINVAL;
    if (m.target > 1 && m.target < FL_PID_LIMIT && m.generation) {
        struct qos_endpoint *slot = &qos_endpoints[m.target];
        mtx_lock(&endpoint_gate);
        if (req->bind == HUB_QOS_REGISTER) {
            if (*bound || (client->pid && (client->pid != m.target ||
                                           client->generation != m.generation)))
                rc = -EPERM;
            else if (slot->tx && (slot->generation == m.generation ||
                     zx_object_wait_one(slot->tx, ZX_CHANNEL_PEER_CLOSED, 0, NULL)))
                rc = -EBUSY;
            else {
                if (slot->tx)
                    zx_handle_close(slot->tx);
                *slot = (struct qos_endpoint){server, h, m.generation};
                *bound = m.target;
                h = 0;
                rc = 0;
            }
        } else if (!*bound || *bound != m.sender || qos_endpoints[*bound].owner != server)
            rc = -EPERM;
        else if (!slot->tx || slot->generation != m.generation)
            rc = -ESRCH;
        else {
            zx_status_t st = zx_channel_write(slot->tx, 0, &m, sizeof m, &h, 1);
            h = 0;
            rc = !st ? 0 : st == ZX_ERR_PEER_CLOSED ? -ESRCH : -EIO;
        }
        mtx_unlock(&endpoint_gate);
    }
    if (h)
        zx_handle_close(h);
    int reply[2] = {(int)req->txid, rc};
    zx_channel_write(server, 0, reply, sizeof reply, NULL, 0);
}
static void qos_unregister(zx_handle_t server, unsigned id) {
    if (!id)
        return;
    mtx_lock(&endpoint_gate);
    if (qos_endpoints[id].owner == server) {
        zx_handle_close(qos_endpoints[id].tx);
        qos_endpoints[id] = (struct qos_endpoint){0};
    }
    mtx_unlock(&endpoint_gate);
}
static int qos_submit(int op, const struct qos_remote *m, zx_handle_t *rx) {
    zx_handle_t tx;
    if (!registry || zx_channel_create(0, rx, &tx))
        return -EIO;
    struct request r = {.bind=op};
    memcpy(r.path, m, sizeof *m);
    int reply[2];
    zx_channel_call_args_t args = {.wr_bytes=&r, .wr_num_bytes=sizeof r, .wr_handles=&tx,
        .wr_num_handles=1, .rd_bytes=reply, .rd_num_bytes=sizeof reply};
    unsigned bytes = 0, handles = 0;
    int st = zx_channel_call(registry, 0, m->deadline, &args, &bytes, &handles);
    int rc = st == ZX_ERR_TIMED_OUT ? -ETIMEDOUT :
             st || bytes != sizeof reply || handles ? -EIO : reply[1];
    if (rc) {
        zx_handle_close(*rx);
        *rx = 0;
    }
    return rc;
}
int hub_qos_attach(unsigned id, unsigned generation, zx_handle_t *rx) {
    struct qos_remote m = {.target=id, .generation=generation, .deadline=zx_deadline_after(2000000000)};
    return qos_submit(HUB_QOS_REGISTER, &m, rx);
}
int hub_qos_send(const struct qos_remote *m) {
    zx_handle_t rx;
    int rc = qos_submit(HUB_QOS_SEND, m, &rx);
    if (rc)
        return rc;
    zx_signals_t seen = 0;
    int st = zx_object_wait_one(rx, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, m->deadline, &seen);
    unsigned bytes = 0;
    if (st || !(seen & ZX_CHANNEL_READABLE))
        rc = st == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -ESRCH;
    else if (zx_channel_read(rx, 0, &rc, NULL, sizeof rc, 0, &bytes, NULL) || bytes != sizeof rc)
        rc = -EIO;
    zx_handle_close(rx);
    return rc;
}
