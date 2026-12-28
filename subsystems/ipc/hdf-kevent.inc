// SPDX-License-Identifier: GPL-2.0-only
// Serialized by vi_gate. Publishers wait on a duplicate outside this lock.
// Same transport as HDF input, separate queues and listener lifetimes.
struct hk_wait {
    uint64_t token;
    zx_time_t deadline;
    unsigned left;
    zx_handle_t signal;
};
static struct hk_wait hk_waits[HK_WAITS];
static uint64_t hk_next;
static zx_handle_t hk_idle, hk_idle_owner;
static void hk_done(struct hk_wait *w) {
    zx_object_signal(w->signal, 0, ZX_USER_SIGNAL_0);
    zx_handle_close(w->signal);
    *w = (struct hk_wait){0};
}
static int hk_ack(struct vi_connection *c, uint64_t token) {
    for (unsigned i = 0; i < HK_WAITS; ++i) {
        struct hk_wait *w = &hk_waits[i];
        if (!token || token != w->token || c->tokens[i] != token)
            continue;
        c->tokens[i] = 0;
        if (!--w->left)
            hk_done(w);
        return 0;
    }
    return -ENOENT;
}
static void hk_stop(struct vi_connection *c) {
    for (unsigned i = 0; i < HK_WAITS; ++i)
        if (c->tokens[i])
            hk_ack(c, c->tokens[i]);
    c->queue->head = c->queue->count = c->queue->reserved = 0;
}
static void hk_wake_idle(void) {
    if (hk_idle) {
        zx_object_signal(hk_idle, 0, ZX_USER_SIGNAL_0);
    }
}
static void hk_release_idle(zx_handle_t server) {
    if (hk_idle && hk_idle_owner == server) {
        hk_wake_idle();
        zx_handle_close(hk_idle);
        hk_idle_owner = hk_idle = 0;
    }
}
static int hk_open_wait(zx_handle_t *signal, zx_handle_t *out) {
    if (zx_event_create(0, signal))
        return -ENOMEM;
    if (zx_handle_duplicate(*signal, ZX_RIGHT_WAIT | ZX_RIGHT_TRANSFER, out)) {
        zx_handle_close(*signal);
        *signal = 0;
        return -ENOMEM;
    }
    return 1;
}
static int hk_publish(struct hk_event e, zx_handle_t *out) {
    if (!hk_valid(&e))
        return -EINVAL;
    e.token = e.reserved = 0;
    unsigned slot = HK_WAITS;
    if (hk_sync(&e)) {
        zx_time_t now = zx_clock_get_monotonic();
        for (unsigned i = 0; i < HK_WAITS; ++i) {
            struct hk_wait *w = &hk_waits[i];
            if (w->token && w->deadline <= now) {
                zx_handle_close(w->signal);
                *w = (struct hk_wait){0};
            }
            if (!w->token)
                slot = i;
        }
        if (slot == HK_WAITS)
            return -EBUSY;
        struct hk_wait *w = &hk_waits[slot];
        int rc = hk_open_wait(&w->signal, out);
        if (rc < 0)
            return rc;
        e.token = w->token = ++hk_next;
        w->deadline = now + 5000000000LL;
    }
    for (struct vi_connection *c = vi_clients; c; c = c->next) {
        if (!c->queue || c->revoked || !c->listening)
            continue;
        uint64_t lost = hk_push(c->queue, &e);
        if (lost)
            hk_ack(c, lost);
        if (e.token) {
            c->tokens[slot] = e.token;
            ++hk_waits[slot].left;
        }
        vi_signal(c);
    }
    char line[128];
    int len = snprintf(line, sizeof line, "FL_HDF_KEVENT class=%u event=%u sync=%u pending=%u ms=%lld\n",
                       (unsigned)e.cls, e.id, !!e.token, e.token ? hk_waits[slot].left : 0,
                       (long long)(zx_clock_get_monotonic()/1000000));
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, len);
    if (e.token && !hk_waits[slot].left)
        hk_done(&hk_waits[slot]);
    return !!e.token;
}
int fl_hdf_display_state(unsigned *) HUB_LABEL_WEAK_IMPORT;
static int hk_monitor(void *unused) {
    (void)unused;
    unsigned off = 0;
    while (1) {
        unsigned next;
        if (fl_hdf_display_state(&next))
            return 0;
        if (next != off) {
            zx_handle_t h = 0;
            mtx_lock(&vi_gate);
            int rc = hk_publish((struct hk_event){.cls = HK_POWER, .id = next ? HK_OFF : HK_ON}, &h);
            mtx_unlock(&vi_gate);
            if (rc >= 0)
                off = next;
            if (h) {
                if (zx_object_wait_one(h, ZX_USER_SIGNAL_0, zx_deadline_after(5000000000LL), NULL))
                    zx_debug_write("FL_HDF display ACK timeout\n", sizeof("FL_HDF display ACK timeout\n") - 1);
                zx_handle_close(h);
            }
        }
        zx_nanosleep(zx_deadline_after(16000000));
    }
}
