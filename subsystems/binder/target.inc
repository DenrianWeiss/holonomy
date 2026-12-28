// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 binder_transaction: a missing binder_ref fails, a dead
// binder_node yields BR_DEAD_REPLY. A write-only ioctl leaves this work
// on the originating thread until a read can consume the entire word.
enum { DEAD_REPLY = 0x7205, FAILED_REPLY = 0x7211 };
static _Thread_local uint32_t transaction_error;
static int transaction_result(uint64_t *io, uint32_t error, unsigned consumed) {
    transaction_error = error;
    io[1] += consumed;
    if (!io[3])
        return 0;
    if (io[3] < sizeof error)
        return -28;
    if (__arch_copy_to_user((void *)io[5], &error, sizeof error))
        return -14;
    io[4] = sizeof error;
    transaction_error = 0;
    return 0;
}

// hub_endpoint cannot distinguish a missing receiver from a transport
// failure. Consult existing owner watches first, without consuming a
// BR_DEAD_BINDER notification. Only probe the hub on an unwatched miss.
static unsigned missing_owner(unsigned owner) {
    for (unsigned i = 0; i < watch_limit; ++i) {
        const struct watch *w = &watches[i];
        if (!w->handle || w->handle == UINT32_MAX || w->handle >> 16 != owner ||
            w->state == WATCH_CLEAR)
            continue;
        if (w->state != WATCH_LIVE)
            return DEAD_REPLY;
        return zx_object_wait_one(w->peer, ZX_SOCKET_PEER_CLOSED, 0, NULL) ?
               FAILED_REPLY : DEAD_REPLY;
    }
    zx_handle_t peer = 0;
    int rc = hub_binder_watch(owner, &peer);
    if (rc)
        return rc == 1 ? DEAD_REPLY : FAILED_REPLY;
    int closed = !zx_object_wait_one(peer, ZX_SOCKET_PEER_CLOSED, 0, NULL);
    zx_handle_close(peer);
    return closed ? DEAD_REPLY : FAILED_REPLY;
}

// Each supervisor owns a separate Zircon handle table. Cache only the
// sender of an already resolved named process endpoint. As in hub.c,
// duplicate after checking for peer closure. This never retains the
// receiver. No reply, callback, descriptor, or import lease is cached.
// strong_import and translation are still performed by exchange per call.
struct binder_destination {
    unsigned owner;
    zx_handle_t peer;
};
static struct binder_destination destinations[33];
static unsigned destination_source, destination_hits, destination_queries;

static zx_handle_t process_destination(const char *name, unsigned owner) {
    unsigned self = fl_session_binder_owner();
    if (!self)
        return hub_endpoint(name, 0);
    if (destination_source != self) {
        // Fork normally enters a fresh runner. Do not carry supervisor
        // state between distinct owner generations in a reused runner.
        for (unsigned i = 0; i < sizeof destinations / sizeof destinations[0]; ++i) {
            if (destinations[i].peer)
                zx_handle_close(destinations[i].peer);
            destinations[i].peer = 0;
        }
        destination_source = self;
        destination_hits = destination_queries = 0;
    }
    struct binder_destination *slot = &destinations[owner ? 1 + owner % 32 : 0];
    if (slot->peer && slot->owner == owner) {
        zx_handle_t copy = 0;
        if (zx_object_wait_one(slot->peer, ZX_SOCKET_PEER_CLOSED, 0, NULL) == ZX_ERR_TIMED_OUT &&
            !zx_handle_duplicate(slot->peer, ZX_RIGHT_SAME_RIGHTS, &copy)) {
            ++destination_hits;
            return copy;
        }
        zx_handle_close(slot->peer);
        slot->peer = 0;
    }
    ++destination_queries;
    zx_handle_t dst = hub_endpoint(name, 0);
    if (dst) {
        zx_handle_t copy = 0;
        if (!zx_handle_duplicate(dst, ZX_RIGHT_SAME_RIGHTS, &copy)) {
            if (slot->peer)
                zx_handle_close(slot->peer);
            *slot = (struct binder_destination){owner, copy};
        }
    }
    return dst;
}

// The sender calls ensure_inbox before exporting a node. A nonzero
// imported handle names a particular owner generation, never a service
// awaiting registration. Callback and reply routes are also one-shot.
static int context_seen;
static zx_time_t context_start_deadline;
static unsigned transaction_destination(const char *name, unsigned target, unsigned callback,
                                        int transaction, int registering, zx_handle_t *dst) {
    if (target && (!(target >> 16) || !(target & 65535))) {
        *dst = 0;
        return FAILED_REPLY;
    }
    if (!transaction || callback) {
        *dst = hub_endpoint(name, 0);
        return *dst ? 0 : DEAD_REPLY;
    }
    *dst = process_destination(name, target >> 16);
    if (target)
        return *dst ? 0 : missing_owner(target >> 16);
    // Preserve the existing startup grace only for a first lookup of
    // handle zero. A process that already saw samgr must observe its death.
    if (!*dst && !registering && !context_seen && !manager) {
        if (!context_start_deadline)
            context_start_deadline = zx_deadline_after(5000000000LL);
        if (zx_clock_get_monotonic() < context_start_deadline) {
            unlock_guest();
            // A context notification is only a hint. Resolve the real
            // endpoint again even on timeout, closing the registration race.
            int rc = hub_binder_wait_context(context_start_deadline);
            lock_guest();
            if (manager)
                return FAILED_REPLY;
            *dst = hub_endpoint(name, 0);
            if (!*dst && rc && zx_clock_get_monotonic() < context_start_deadline)
                return FAILED_REPLY;
        }
    }
    if (*dst)
        context_seen = 1;
    return *dst ? 0 : DEAD_REPLY;
}
