// SPDX-License-Identifier: GPL-2.0-only
// Export ids are stable across successive remote reference lifetimes.
// Each node can have at most one outstanding initial notice. Intrusive
// links avoid a large per-thread array and allocation after socket commit.
static _Thread_local unsigned notice_count, notice_head, notice_tail;
static void pop_notice(int delivered) {
    struct export_node *n = &exports[notice_head];
    notice_head = n->next;
    n->next = 0;
    if (delivered) {
        n->awaiting |= n->queued;
        n->pins |= n->queued;
    }
    n->queued = 0;
    n->announced = !!n->pins;
    if (!--notice_count)
        notice_tail = 0;
}
static void discard_notices(void) {
    while (notice_count)
        pop_notice(0);
}
static void published(const struct packet *p, unsigned pid) {
    // translate() already validated all offsets and converted local nodes
    // to handles. Only include objects from the committed packet.
    for (size_t i = 0; i < p->tx.offset_size; i += 8) {
        uint64_t off;
        struct flat object;
        memcpy(&off, p->body + ((p->tx.size + 7) & ~7UL) + i, 8);
        memcpy(&object, p->body + off, sizeof object);
        unsigned id = object.object & 65535;
        if (object.type != 0x73682a85 || object.object >> 16 != pid || !id || id > local_count ||
            exports[id].queued || exports[id].pins == 3)
            continue;
        exports[id].queued = 3u & ~exports[id].pins;
        exports[id].announced = 1;
        if (notice_tail)
            exports[notice_tail].next = id;
        else
            notice_head = id;
        notice_tail = id;
        ++notice_count;
    }
}
// Commit after the records and the outer ioctl reach the client.
static void commit_notices(unsigned count) {
    while (count--)
        pop_notice(1);
}
static int emit_notices(uint64_t *io, int complete, unsigned *staged) {
    // One pair of BR_INCREFS and BR_ACQUIRE plus an optional
    // BR_TRANSACTION_COMPLETE. The wire stream has four-byte alignment.
    uint64_t room = io[3];
    if (complete && room < 4)
        return -28;
    if (complete)
        room -= 4;
    for (unsigned id = notice_head; id; id = exports[id].next) {
        unsigned mask = exports[id].queued;
        size_t bytes = mask == 3 ? 40 : 20;
        if (room < bytes)
            break;
        uint32_t records[10] = {0x80107207, 0, 0, 0, 0, 0x80107208};
        memcpy(records + 1, &exports[id].object.object, 8);
        memcpy(records + 3, &exports[id].object.cookie, 8);
        memcpy(records + 6, records + 1, 16);
        if (__arch_copy_to_user((void *)(io[5] + io[4]), records + (mask == 2 ? 5 : 0), bytes))
            return -14;
        ++*staged;
        io[4] += bytes;
        room -= bytes;
    }
    if (complete) {
        uint32_t done = 0x7206;
        if (__arch_copy_to_user((void *)(io[5] + io[4]), &done, 4))
            return -14;
        io[4] += 4;
    }
    return io[4] ? 0 : -28;
}
static int confirm_notice(unsigned cmd, uintptr_t address) {
    uint64_t pair[2];
    if (read_guest(pair, address, sizeof pair))
        return -14;
    unsigned bit = cmd == 0x40106308 ? 1 : 2;
    unsigned pos, id = export_lookup(pair[0], pair[1], &pos);
    if (!id || !(exports[id].awaiting & bit))
        return -22;
    exports[id].awaiting &= ~bit;
#ifdef FL_BINDER_REMOTE_REFS
    consider_drop(id);
#endif
    return 0;
}
