// SPDX-License-Identifier: GPL-2.0-only
// Protected by the guest dispatch lock. Only a receiver owns its endpoint.
// Linux 6.6 binder_thread_write keeps death work until BC_DEAD_BINDER_DONE,
// even if BC_CLEAR_DEATH_NOTIFICATION arrives before the first read.
enum watch_state { WATCH_LIVE, WATCH_DEAD, WATCH_SENT, WATCH_ACK, WATCH_CLEAR };
static struct watch {
    unsigned handle;
    uint64_t cookie;
    zx_handle_t peer;
    enum watch_state state;
    unsigned clearing;
    uint64_t key;
} *watches;
// A process can import thousands of independent nodes. A retiring
// notification can coexist with a new one on the same binder_ref.
// Port packets retain indices, never pointers into this growable array.
static uint32_t watch_capacity;
static int reserve_watch(void) {
    uint32_t next = watch_capacity ? watch_capacity * 2 : 32;
    if (next <= watch_capacity)
        return -12;
    struct watch *grown = realloc(watches, (size_t)next * sizeof *grown);
    if (!grown)
        return -12;
    memset(grown + watch_capacity, 0, (next - watch_capacity) * sizeof *grown);
    watches = grown;
    watch_capacity = next;
    return 0;
}
// Each watch has a private peer handle. Closing it cancels its async wait.
// A previously queued packet may still arrive after clear and slot reuse.
static zx_handle_t death_port;
static uint64_t death_generation;
static unsigned watch_limit;
static void arm_death(struct watch *w) {
    if (!death_port && zx_port_create(0, &death_port))
        return;
    // Never recycle a generation while a stale notification may be queued.
    // After exhausting the key space fall back to synchronous owner checks.
    if (death_generation >= UINT32_MAX)
        return;
    uint64_t key = (++death_generation << 32) | (uint32_t)(w - watches);
    if (key && !zx_object_wait_async(w->peer, death_port, key, ZX_SOCKET_PEER_CLOSED, 0))
        w->key = key;
}
static void drain_deaths(void) {
    if (!death_port)
        return;
    zx_port_packet_t pkt;
    for (;;) {
        int rc = zx_port_wait(death_port, 0, &pkt);
        if (rc == ZX_ERR_TIMED_OUT)
            break;
        if (rc) {
            // Revert to direct owner checks if the port becomes unusable.
            zx_handle_close(death_port);
            death_port = 0;
            for (unsigned i = 0; i < watch_limit; ++i)
                watches[i].key = 0;
            break;
        }
        uint32_t slot = (uint32_t)pkt.key;
        if (slot >= watch_limit)
            continue;
        struct watch *w = &watches[slot];
        if (w->handle && w->state == WATCH_LIVE && w->key == pkt.key && w->key)
            w->key = 0; // verify PEER_CLOSED before publishing the death
    }
}
static int ensure_inbox(unsigned pid) {
    if (!inbox) {
        char name[48];
        snprintf(name, sizeof name, "binder.%u", pid);
        inbox = hub_endpoint(name, 1);
    }
    return inbox ? 0 : -12;
}
static int refresh_watch(struct watch *w) {
    if (w->state != WATCH_LIVE)
        return 0;
    int rc = zx_object_wait_one(w->peer, ZX_SOCKET_PEER_CLOSED, 0, NULL);
    if (rc == ZX_ERR_TIMED_OUT)
        return 0;
    if (rc)
        return -5;
    zx_handle_close(w->peer);
    w->peer = 0;
    w->state = WATCH_DEAD;
    return 0;
}
static int watch_change(unsigned cmd, uintptr_t ptr) {
    uint32_t id = 0;
    uint64_t cookie;
    if (cmd != 0x40086310) {
        if (read_guest(&id, ptr, 4))
            return -14;
        // Never look up an unimported object. Zero is the context manager.
        if (!known(id) || (id && (!(id >> 16) || !(id & 65535))))
            return 0;
        if (!id)
            id = UINT32_MAX;
        ptr += 4;
    }
    if (read_guest(&cookie, ptr, 8))
        return -14;
    struct watch *empty = NULL;
    for (unsigned i = 0; i < watch_limit; i++) {
        struct watch *w = &watches[i];
        if (!w->handle) {
            if (!empty)
                empty = w;
            continue;
        }
        if (cmd == 0x40086310) {
            if (w->cookie == cookie && w->state == WATCH_SENT) {
                w->state = w->clearing ? WATCH_CLEAR : WATCH_ACK;
                return 0;
            }
            continue;
        }
        if (w->handle != id || w->clearing)
            continue;
        // Only one active death recipient per binder_ref, regardless of cookie.
        if (cmd == 0x400c630e || w->cookie != cookie)
            return 0;
        if (cmd != 0x400c630f)
            return -22;
        int rc = refresh_watch(w);
        if (rc)
            return rc;
        w->clearing = 1;
        if (w->state == WATCH_LIVE || w->state == WATCH_ACK) {
            if (w->peer)
                zx_handle_close(w->peer);
            w->peer = 0;
            w->state = WATCH_CLEAR;
        }
        return 0;
    }
    if (cmd != 0x400c630e)
        return 0;
    if (!empty) {
        if (watch_limit == watch_capacity && reserve_watch())
            return -12;
        empty = &watches[watch_limit];
    }
    zx_handle_t peer = 0;
    int rc = hub_binder_watch(id == UINT32_MAX ? 0 : id >> 16, &peer);
    if (rc < 0)
        return rc;
    // Unlike imported nonzero handles, zero may refer to a manager that
    // has never registered. Its absence is not evidence of a dead owner.
    if (rc && id == UINT32_MAX)
        return 0;
    *empty = (struct watch){id, cookie, peer, rc ? WATCH_DEAD : WATCH_LIVE, 0, 0};
    unsigned used = (unsigned)(empty - watches) + 1;
    if (used > watch_limit)
        watch_limit = used;
    if (!rc)
        arm_death(empty);
    return 0;
}
static int watch_event(uint64_t *io) {
    drain_deaths();
    while (watch_limit && !watches[watch_limit - 1].handle)
        --watch_limit;
    for (unsigned i = 0; i < watch_limit; i++) {
        struct watch *w = &watches[i];
        if (!w->handle || (w->state == WATCH_LIVE && w->key))
            continue;
        int rc = refresh_watch(w);
        if (rc)
            return rc;
        if (w->state != WATCH_DEAD && w->state != WATCH_CLEAR)
            continue;
        unsigned cmd = w->state == WATCH_CLEAR ? 0x80087210 : 0x8008720f;
        if (io[3] < 12)
            return -28;
        if (__arch_copy_to_user((void *)io[5], &cmd, 4) ||
            __arch_copy_to_user((void *)(io[5] + 4), &w->cookie, 8))
            return -14;
        if (w->state == WATCH_DEAD)
            w->state = WATCH_SENT;
        else
            *w = (struct watch){0};
        io[4] = 12;
        return 1;
    }
    return 0;
}
