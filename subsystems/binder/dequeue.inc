// SPDX-License-Identifier: GPL-2.0-only
// Linux binder_thread_read and Starnix dequeue_command check the available
// command space before taking work. Under the guest gate no other looper
// can consume this socket between peek, pinning a route and dequeue.
enum { DEQUEUE_RETRY = 1, DEQUEUE_CLOSED = 2, DEQUEUE_PRESSURE = 3, DEQUEUE_SHORT = 4 };
static size_t command_room(int incoming, int context) {
    return sizeof(uint32_t) + sizeof(struct tx) + (incoming && context ? sizeof(uint64_t) : 0);
}
static int request_context(uint64_t target) {
    if (!target)
        return secctx;
    unsigned id = target & 65535;
    return id && id <= local_count && (exports[id].object.flags & 0x1000);
}

// A short buffer or temporary registry failure leaves the datagram in place,
// including any escrowed FDs. A gone caller must instead be drained so that
// subsequent requests can proceed. The caller owns the receipt until commit.
static int prepare_dequeue(zx_handle_t src, struct packet *p, uint64_t room,
                           struct received *r, int *abandoned, struct async_packet **pending) {
    size_t n = 0;
    *abandoned = 0;
    int status = zx_socket_read(src, ZX_SOCKET_PEEK, p, offsetof(struct packet, body), &n);
    if (status == ZX_ERR_SHOULD_WAIT || status == ZX_ERR_PEER_CLOSED)
        return status == ZX_ERR_SHOULD_WAIT ? DEQUEUE_RETRY : DEQUEUE_CLOSED;
    if (status)
        return -EIO;
    if (n < offsetof(struct packet, body))
        return 0; // terminal command or invalid packet
    int incoming = !reply || p->callback;
    if (room < command_room(incoming, incoming && request_context(p->tx.target)))
        return DEQUEUE_SHORT;
    if (!reply && (p->tx.flags & 1)) {
        int rc = async_reserve(p, pending);
        return rc == -ENOMEM ? DEQUEUE_PRESSURE : rc;
    }
    if (!incoming || (p->tx.flags & 1) || !valid_route(&p->route, p->owner, p->sender))
        return 0;
    int rc = hub_binder_reply(p->sender, 1, &r->target);
    if (rc && rc != -ENOENT) {
        static unsigned dequeue_errors;
        if (dequeue_errors++ < 32)
            TRACE("FL_BINDER_DEQUEUE rc=%d incoming=%d reply=%lu target=%lu manager=%lu\n",
                  rc, incoming, (unsigned long)reply, (unsigned long)reply_target,
                  (unsigned long)manager);
    }
    if (rc == -ENOENT) {
        *abandoned = 1;
        return 0;
    }
    // Linux binder_thread_read never fails the ioctl on a temporary driver
    // bookkeeping stall. The packet was only peeked and lookup is read-only,
    // so wait and retry rather than handing -ETIMEDOUT/-EIO to the guest.
    if (rc == -ETIMEDOUT || rc == -EAGAIN || rc == -EIO || rc == -EINTR) {
        static unsigned retries;
        unsigned n = ++retries;
        if (n <= 16 || !(n & (n - 1)))
            TRACE("FL_BINDER_DEQUEUE_RETRY rc=%d n=%u\n", rc, n);
        return DEQUEUE_RETRY;
    }
    return rc;
}

// binder_thread_read emits BR_NOOP if the next transaction doesn't fit.
// Neither a queued packet nor its escrow ticket has been consumed. When even
// BR_NOOP cannot fit, return success with read_consumed unchanged so the
// caller retries with a larger buffer instead of failing the ioctl.
static int short_read_result(uint64_t *io) {
    uint32_t noop = 0x720c;
    if (io[3] < sizeof noop)
        return 1;
    if (__arch_copy_to_user((void *)io[5], &noop, sizeof noop))
        return -EFAULT;
    io[4] = sizeof noop;
    return 1; // receive() already produced a command
}
