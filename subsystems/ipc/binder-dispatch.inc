// SPDX-License-Identifier: GPL-2.0-only
// Binder synchronous replies must not queue behind filesystem requests on
// the sender's hub connection. Give each supervisor its own call channel,
// with a single port worker per VM, independent of the volume RPC locks.
#include <stdatomic.h>
enum { HUB_BINDER_ATTACH = -57, BINDER_CALL_BUDGET = 16 };
struct binder_call { uint32_t txid, id, lookup; };
static _Atomic zx_handle_t binder_client;
static atomic_int binder_closed;
static zx_handle_t binder_port;
static once_flag binder_once = ONCE_FLAG_INIT;

static void binder_respond(zx_handle_t server, unsigned txid, unsigned id, int lookup) {
    struct binder_reply_result result = {.txid = txid, .status = -EINVAL};
    zx_handle_t endpoint = 0;
    if (id && (lookup == 0 || lookup == 1)) {
        mtx_lock(&reply_gate);
        result.status = binder_reply_open(id, lookup, &endpoint);
        mtx_unlock(&reply_gate);
    }
    // A failed write also consumes the handle. Peer closure then retires
    // the route through the same observer as a normal transaction exit.
    zx_channel_write(server, 0, &result, sizeof result, &endpoint, endpoint ? 1 : 0);
}
static void binder_arm(zx_handle_t server) {
    if (!binder_port || zx_object_wait_async(server, binder_port, server,
            ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, 0))
        zx_handle_close(server);
}
static int binder_dispatch(void *arg) {
    (void)arg;
    zx_port_packet_t packet;
    while (!zx_port_wait(binder_port, ZX_TIME_INFINITE, &packet)) {
        zx_handle_t server = (zx_handle_t)packet.key;
        if (packet.status || (packet.signal.observed & ZX_CHANNEL_PEER_CLOSED)) {
            zx_handle_close(server);
            continue;
        }
        // Only this worker owns the server handle. Exactly one observer
        // is armed per endpoint, and continuously busy clients rotate.
        for (unsigned n = 0; n < BINDER_CALL_BUDGET; ++n) {
            struct binder_call request;
            unsigned bytes = 0;
            int rc = zx_channel_read(server, 0, &request, NULL, sizeof request, 0, &bytes, NULL);
            if (rc == ZX_ERR_SHOULD_WAIT)
                break;
            if (rc || bytes != sizeof request) {
                zx_handle_close(server);
                server = 0;
                break;
            }
            binder_respond(server, request.txid, request.id, request.lookup);
        }
        if (server)
            binder_arm(server);
    }
    return 0;
}
static void binder_port_init(void) {
    if (zx_port_create(0, &binder_port))
        return;
    thrd_t thread;
    if (thrd_create(&thread, binder_dispatch, NULL) != thrd_success) {
        zx_handle_close(binder_port);
        binder_port = 0;
        return;
    }
    thrd_detach(thread);
}
static zx_handle_t binder_channel(void) {
    if (atomic_load(&binder_closed))
        return 0;
    zx_handle_t current = atomic_load(&binder_client);
    if (current)
        return current;
    zx_handle_t client, server;
    if (zx_channel_create(0, &client, &server))
        return 0;
    struct request attach = {.bind = HUB_BINDER_ATTACH};
    if (zx_channel_write(registry, 0, &attach, sizeof attach, &server, 1)) {
        zx_handle_close(client);
        return 0;
    }
    if (atomic_compare_exchange_strong(&binder_client, &current, client))
        return client;
    zx_handle_close(client);
    return current;
}
