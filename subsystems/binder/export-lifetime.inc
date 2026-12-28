// SPDX-License-Identifier: GPL-2.0-only
// Each publication has independent peer-closed waits. Transferring or
// forwarding a reference duplicates the remote endpoint; the last handle
// (including in-flight channels) closing is the release linearization point.
// The port owns no guest pointers. A local handle is kept until its one-shot
// packet is drained, so its value cannot be reused by a subsequent transfer.
static zx_handle_t export_port;
static unsigned release_head, release_tail;
static _Thread_local unsigned staged_drop;

static void drain_export_port(void);

static int export_pair(unsigned id, zx_handle_t peers[2]) {
    if (!id || id > local_count)
        return -EINVAL;
    drain_export_port();
    if (!export_port && zx_port_create(0, &export_port))
        return -ENOMEM;
    struct export_node *n = &exports[id];
    for (unsigned i = 0; i < 2; ++i) {
        zx_handle_t local = 0;
        // Index 0 is strong, index 1 weak.
        if (n->live[i] == UINT32_MAX || zx_eventpair_create(0, &local, &peers[i]) ||
            zx_object_wait_async(local, export_port, ((uint64_t)local << 32) | (id << 1) | i,
                                 ZX_EVENTPAIR_PEER_CLOSED, 0)) {
            if (local) {
                zx_handle_close(local);
                zx_handle_close(peers[i]);
            }
            if (i)
                zx_handle_close(peers[0]);
            peers[0] = peers[1] = 0;
            return -ENOMEM;
        }
        ++n->live[i];
    }
    return 0;
}

static unsigned drop_mask(const struct export_node *n) {
    if (n->queued || n->awaiting || n->live[0] || n->lane.busy)
        return 0;
    return n->pins & (n->live[1] ? 2u : 3u);
}

static void consider_drop(unsigned id) {
    struct export_node *n = &exports[id];
    if (!drop_mask(n) || n->dropping)
        return;
    n->dropping = 1;
    if (release_tail)
        exports[release_tail].release_next = id;
    else
        release_head = id;
    release_tail = id;
}

static void drain_export_port(void) {
    if (!export_port)
        return;
    zx_port_packet_t pkt;
    while (!zx_port_wait(export_port, 0, &pkt)) {
        unsigned id = (uint32_t)pkt.key >> 1, which = pkt.key & 1;
        zx_handle_close((zx_handle_t)(pkt.key >> 32));
        if (id && id <= local_count && exports[id].live[which]) {
            --exports[id].live[which];
            consider_drop(id);
        }
    }
}

static void pop_drop(void) {
    struct export_node *n = &exports[release_head];
    release_head = n->release_next;
    n->release_next = n->dropping = 0;
    if (!release_head)
        release_tail = 0;
}

static void commit_drop(void) {
    if (!staged_drop)
        return;
    struct export_node *n = &exports[release_head];
    n->pins &= ~staged_drop;
    n->announced = !!n->pins;
    staged_drop = 0;
    pop_drop();
}

// Run only outside synchronous reply processing. Recheck all references
// under the gate in case an object was re-exported before this looper read.
static int emit_drop(uint64_t *io) {
    drain_export_port();
    while (release_head) {
        struct export_node *n = &exports[release_head];
        unsigned mask = drop_mask(n);
        if (!mask) {
            pop_drop();
            continue;
        }
        uint32_t words[10];
        unsigned count = 0;
        for (unsigned bit = 2; bit; bit >>= 1) {
            if (!(mask & bit))
                continue;
            words[count] = bit == 2 ? 0x80107209u : 0x8010720au;
            memcpy(words + count + 1, &n->object.object, 8);
            memcpy(words + count + 3, &n->object.cookie, 8);
            count += 5;
        }
        if (io[3] < count * 4)
            return short_read_result(io);
        if (__arch_copy_to_user((void *)io[5], words, count * 4))
            return -EFAULT;
        io[4] = count * 4;
        staged_drop = mask;
        return 1;
    }
    return 0;
}
