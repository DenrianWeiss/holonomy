// SPDX-License-Identifier: GPL-2.0-only
// binder_proc_transaction / binder_free_buf: serialize TF_ONE_WAY per
// exported node through BC_FREE_BUFFER. All lists belong to the guest gate.
// Only packets which actually contend need another copy. Keep the claimed
// escrow channel with the packet; no guest fd is installed until delivery.
struct async_packet {
    struct async_packet *next;
    zx_handle_t channel;
    unsigned id;
    size_t size;
    unsigned char wire[];
};
static struct async_lane context_lane;
static struct async_packet *async_ready, *async_tail;
static size_t async_bytes;
static zx_handle_t async_event;
static uint32_t async_slots[BINDER_UNITS]; // node + 1, including context
static struct async_lane *async_node(unsigned id) {
    return id ? &exports[id].lane : &context_lane;
}
static void async_dispose(struct async_packet **slot) {
    struct async_packet *w = *slot;
    if (w) {
        if (w->channel)
            zx_handle_close(w->channel);
        free(w);
        *slot = NULL;
    }
}

// Called on a peeked header. Failure leaves both packet and ticket intact.
static int async_reserve(const struct packet *p, struct async_packet **slot) {
    unsigned id = p->tx.target & 65535;
    if (id > local_count || !async_node(id)->busy)
        return 0;
    if (p->tx.size > sizeof p->body || p->tx.offset_size > sizeof p->body ||
        payload(&p->tx) > sizeof p->body)
        return 0; // let the regular wire checks reject it
    size_t n = offsetof(struct packet, body) + payload(&p->tx);
    size_t bytes = sizeof(struct async_packet) + n;
    if (bytes > BINDER_UNITS * BINDER_UNIT - async_bytes)
        return -ENOMEM;
    struct async_packet *w = malloc(bytes);
    if (!w)
        return -ENOMEM;
    *w = (struct async_packet){.id = id, .size = n};
    *slot = w;
    return 0;
}

static void async_queue(struct async_packet **slot, const struct packet *p,
                        zx_handle_t *channel) {
    struct async_packet *w = *slot;
    *slot = NULL;
    w->channel = *channel;
    *channel = 0;
    memcpy(w->wire, p, w->size);
    async_bytes += sizeof *w + w->size;
    struct async_lane *lane = async_node(w->id);
    if (lane->tail)
        lane->tail->next = w;
    else
        lane->head = w;
    lane->tail = w;
}

static void async_complete(unsigned id) {
    struct async_lane *lane = async_node(id);
    struct async_packet *w = lane->head;
    if (!w) {
        lane->busy = 0;
#ifdef FL_BINDER_REMOTE_REFS
        if (id)
            consider_drop(id);
#endif
        return;
    }
    if (!(lane->head = w->next))
        lane->tail = NULL;
    w->next = NULL;
    if (async_tail)
        async_tail->next = w;
    else {
        async_ready = w;
        if (async_event)
            (void)zx_object_signal(async_event, 0, ZX_USER_SIGNAL_0);
    }
    async_tail = w;
}
static void async_free(unsigned unit) {
    if (async_slots[unit]) {
        async_complete(async_slots[unit] - 1);
        async_slots[unit] = 0;
    }
}
static void async_dispatch(unsigned id, size_t allocation) {
    if (!allocation) {
        // Failed delivery of queued work must release the next packet.
        async_complete(id);
        return;
    }
    async_node(id)->busy = 1;
    async_slots[(allocation - 1) / BINDER_UNIT] = id + 1;
}

static size_t async_take(struct packet *p, zx_handle_t *channel) {
    struct async_packet *w = async_ready;
    if (!(async_ready = w->next)) {
        async_tail = NULL;
        if (async_event)
            (void)zx_object_signal(async_event, ZX_USER_SIGNAL_0, 0);
    }
    size_t n = w->size;
    async_bytes -= sizeof *w + n;
    memcpy(p, w->wire, n);
    *channel = w->channel;
    free(w);
    return n;
}
