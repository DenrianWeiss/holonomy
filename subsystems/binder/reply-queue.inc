// SPDX-License-Identifier: GPL-2.0-only
// The datagram transport delivers a complete packet or a terminal Binder
// command. Never leave an allocated caller socket attached to a failed send.
static void close_reply_pair(zx_handle_t *receiver, zx_handle_t *peer) {
    if (*receiver)
        zx_handle_close(*receiver);
    if (*peer)
        zx_handle_close(*peer);
    *receiver = *peer = 0;
}

static void signal_reply(zx_handle_t destination, uint32_t command) {
    if (!destination)
        return;
    size_t sent;
    int rc = zx_socket_write(destination, 0, &command, sizeof command, &sent);
    if (rc && rc != ZX_ERR_PEER_CLOSED)
        TRACE("FL_BINDER terminal command=%x status=%d\n", command, rc);
}

// If a service sends its reply then exits, PEER_CLOSED on the process
// endpoint can race READABLE on the private socket. Drain the latter first.
static int read_reply_packet(zx_handle_t receiver, int closed, void *packet, size_t capacity,
                             size_t *bytes) {
    int rc = zx_socket_read(receiver, 0, packet, capacity, bytes);
    if (rc == ZX_ERR_SHOULD_WAIT && closed)
        return ZX_ERR_PEER_CLOSED;
    return rc;
}

static uint32_t transaction_failure(int socket_rc, unsigned missing) {
    if (missing)
        return missing;
    return socket_rc == ZX_ERR_PEER_CLOSED ? DEAD_REPLY : FAILED_REPLY;
}

// Called once after consuming the datagram. Only its sender can CANCEL.
// A receiver must CLAIM even a discarded ticket, then close the escrow.
static int accept_ticket(zx_handle_t src, uint64_t ticket, int discard,
                         zx_handle_t *target, zx_handle_t *channel) {
    zx_handle_t escrow = ticket ? hub_claim(src, ticket) : 0;
    if (!discard && (!ticket || escrow)) {
        *channel = escrow;
        return 1;
    }
    if (escrow)
        zx_handle_close(escrow);
    if (*target) {
        signal_reply(*target, FAILED_REPLY);
        zx_handle_close(*target);
        *target = 0;
    }
    return 0;
}
