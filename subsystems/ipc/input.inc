// SPDX-License-Identifier: GPL-2.0-only
#include "input-queue.inc"
#include <liblinux/rtc.h>
#include <zircon/processargs.h>
enum { HUB_INPUT = -55 };
static struct vi_board vi_devices;
static unsigned vi_serial, vi_held[VI_MAX], vi_hdf_power[VI_MAX];
static mtx_t vi_gate;
struct vi_connection {
    struct vi_connection *next;
    unsigned id, index, revoked;
    unsigned hdf, listening, wakeups, pending_count;
    struct vi_event *pending;
    struct hk_queue *queue;
    uint64_t tokens[HK_WAITS];
    zx_handle_t server, signal;
    struct vi_stream stream;
#if FL_HOST_DISPLAY
    // Parallel timestamps for completed touch packets only, independent
    // of EVIOCSCLOCKID and of partial evdev reads. No coordinates.
    struct { int64_t ingress, dispatch; } syn[VI_QUEUE];
#endif
};
static struct vi_connection *vi_clients;
static void vi_signal(struct vi_connection *c);
#include "hdf-kevent.inc"
static void vi_release(struct vi_connection *c) {
    if (c->index < VI_MAX && vi_held[c->index] == c->id)
        vi_held[c->index] = 0;
}
static void vi_disconnect(zx_handle_t server, unsigned id) {
    if (!id)
        hk_release_idle(server);
    struct vi_connection **slot = &vi_clients;
    while (*slot) {
        struct vi_connection *c = *slot;
        if (c->server != server || (id && c->id != id)) {
            slot = &c->next;
            continue;
        }
        *slot = c->next;
        vi_release(c);
        zx_handle_close(c->signal);
        if (c->queue) {
            hk_stop(c);
            free(c->queue);
        }
        free(c->pending);
        free(c);
    }
}
static void vi_signal(struct vi_connection *c) {
    zx_signals_t mask = c->revoked ? ZX_USER_SIGNAL_2 :
        (c->wakeups || (c->queue && c->queue->count) || c->pending_count || c->stream.tail != c->stream.ready) ? ZX_USER_SIGNAL_0 : 0;
    zx_object_signal(c->signal, (ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_2) & ~mask, mask);
}
// Called under vi_gate. Never log input content.
static void vi_trace(unsigned op, unsigned index, unsigned count) {
    static unsigned samples[5];
    static const char *const labels[] = {"open", "sync", "read", "hdf-open", "hdf-commit"};
    if (samples[op]++ >= 32)
        return;
    char line[96];
    int n = snprintf(line, sizeof line, "FL_EVDEV %s index=%u count=%u\n",
                     labels[op], index, count);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
}
// Keep a separate budget so pointer motion cannot hide button transitions.
// The caller holds vi_gate. Never sample keyboard input or coordinates.
static void vi_button(unsigned readback, unsigned index, struct vi_code event, unsigned value, int64_t ingress) {
    static unsigned samples[2];
    if (event.type != 1 || (event.code != 0x110 && event.code != 0x14a) ||
        samples[readback] >= 512)
        return;
    ++samples[readback];
    char line[128];
    int n = snprintf(line, sizeof line,
                     "FL_BUTTON ms=%ld index=%u code=%x state=%d %s=%u ingress_ms=%ld\n",
                     (long)(zx_clock_get_monotonic() / 1000000), index, event.code,
                     event.value, readback ? "reader" : "receivers", value, (long)(ingress / 1000000));
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
}
static int vi_dispatch(void *arg) {
    zx_handle_t sock = (uintptr_t)arg;
    struct vi_packet p;
    int32_t selected[VI_MAX] = {0};
    while (!zx_object_wait_one(sock, ZX_SOCKET_READABLE | ZX_SOCKET_PEER_CLOSED,
                               ZX_TIME_INFINITE, NULL)) {
        size_t bytes;
        if (zx_socket_read(sock, 0, &p, sizeof p, &bytes) || bytes != sizeof p ||
            p.index >= vi_devices.count)
            break;
        int64_t real, mono;
        if (fl_realtime_sample(&real, &mono))
            break;
        mtx_lock(&vi_gate);
        int count = vi_update(&vi_devices.device[p.index], &selected[p.index], p.event);
        if (count && p.event.type == 1 && p.event.value == 1)
            hk_wake_idle();
        unsigned receivers = 0;
        if (count)
            for (struct vi_connection *c = vi_clients; c; c = c->next) {
                if (c->revoked || c->index != p.index || (c->hdf && (!c->listening || vi_hdf_power[p.index] == 1)) ||
                    (vi_held[p.index] && c->id != vi_held[p.index]))
                    continue;
                ++receivers;
                int64_t ns = vi_ingress_time(p.ingress_ns, mono, c->stream.clock ? mono : real);
                if (count == 2)
                    vi_push(&c->stream, (struct vi_code){3, 0x2f, selected[p.index]}, ns);
#if FL_HOST_DISPLAY
                unsigned before = c->stream.head;
#endif
                vi_push(&c->stream, p.event, ns);
#if FL_HOST_DISPLAY
                if (p.index == 2 && !p.event.type && !p.event.code && c->stream.head != before) {
                    unsigned slot = (c->stream.head + VI_QUEUE - 1) % VI_QUEUE;
                    c->syn[slot].ingress = p.ingress_ns;
                    c->syn[slot].dispatch = mono;
                }
#endif
                if (!p.event.type && !p.event.code)
                    vi_signal(c);
            }
        vi_button(0, p.index, p.event, receivers, p.ingress_ns);
        if (!p.event.type && !p.event.code)
            vi_trace(1, p.index, receivers);
        mtx_unlock(&vi_gate);
    }
    mtx_lock(&vi_gate);
    vi_devices.count = 0;
    hk_wake_idle();
    for (struct vi_connection *c = vi_clients; c; c = c->next) {
        if (c->queue)
            continue;
        c->revoked = 1;
        vi_signal(c);
    }
    mtx_unlock(&vi_gate);
    zx_handle_close(sock);
    return 0;
}
static int vi_start(void) {
    if (mtx_init(&vi_gate, mtx_plain) != thrd_success)
        return -ENOMEM;
    if (fl_hdf_display_state) {
        thrd_t monitor;
        if (thrd_create(&monitor, hk_monitor, NULL) != thrd_success)
            return -ENOMEM;
        thrd_detach(monitor);
    }
    zx_handle_t sock = zx_take_startup_handle(PA_HND(PA_USER0, VI_STARTUP));
    if (!sock)
        return 0;
    size_t bytes;
    thrd_t t;
    if (zx_socket_read(sock, 0, &vi_devices, sizeof vi_devices, &bytes) ||
        bytes != sizeof vi_devices || !vi_devices.count || vi_devices.count > VI_MAX ||
        thrd_create(&t, vi_dispatch, (void *)(uintptr_t)sock) != thrd_success) {
        zx_handle_close(sock);
        return -EIO;
    }
    thrd_detach(t);
    return 0;
}
static int vi_service(zx_handle_t server, const struct request *r, struct vi_reply *rep,
                      zx_handle_t *h) {
    unsigned op = r->ticket & 255, arg = (r->ticket >> 8) & 0xffffff, id = r->ticket >> 32;
    if (op == VI_HK_SEND) {
        struct hk_event e;
        memcpy(&e, r->path, sizeof e);
        return hk_publish(e, h);
    }
    if (op == VI_HK_IDLE) {
        if (arg) {
            hk_release_idle(server);
            return 0;
        }
        if (!vi_devices.count)
            return -ENODEV;
        if (hk_idle)
            return -EBUSY;
        hk_idle_owner = server;
        return hk_open_wait(&hk_idle, h);
    }
    if (op == VI_SYS_CAPS) {
        if (arg >= vi_devices.count)
            return -ENODEV;
        // Public attributes never include pressed keys, positions or active slots.
        const struct vi_caps *d = &vi_devices.device[arg];
        memcpy(&rep->caps, d, offsetof(struct vi_caps, pressed));
        return 0;
    }
    if (op == VI_COUNT)
        return vi_devices.count;
    struct vi_connection *c;
    unsigned count = 0;
    for (c = vi_clients; c; c = c->next) {
        if (c->server == server && c->id == id)
            break;
        ++count;
    }
    if (op == VI_OPEN && !id) {
        unsigned hdf = arg & VI_HDF_FLAG;
        arg &= ~VI_HDF_FLAG;
        if (arg >= vi_devices.count && !(hdf && (arg == VI_MAX || arg == VI_KEVENT)))
            return -ENODEV;
        if (r->peer.ids[1] && r->peer.ids[2] != VI_INPUT_GID && !r->path[0])
            return -EACCES;
        if (count >= 256 || vi_serial == INT32_MAX)
            return -ENFILE;
        c = calloc(1, sizeof *c);
        if (!c)
            return -ENOMEM;
        if (zx_event_create(0, &c->signal) || zx_handle_duplicate(c->signal,
                ZX_RIGHT_WAIT | ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER, h)) {
            if (c->signal)
                zx_handle_close(c->signal);
            free(c);
            return -ENOMEM;
        }
        if (arg == VI_KEVENT && !(c->queue = calloc(1, sizeof *c->queue))) {
            zx_handle_close(c->signal);
            zx_handle_close(*h);
            *h = 0;
            free(c);
            return -ENOMEM;
        }
        c->server = server;
        c->index = arg;
        c->hdf = hdf;
        c->id = ++vi_serial;
        c->next = vi_clients;
        vi_clients = c;
        vi_trace(c->hdf ? 3 : 0, c->index, 1);
        return c->id;
    }
    if (!c)
        return -EBADF;
    if (op == VI_CLOSE) {
        vi_disconnect(server, id);
        return 0;
    }
    if (c->revoked)
        return -ENODEV;
    if (c->queue && op != VI_HDF_LISTEN) {
        switch (op) {
        case VI_HDF_PEEK: {
            int rc = hk_peek(c->queue, &rep->kevent);
            if (rc && c->wakeups)
                --c->wakeups;
            vi_signal(c);
            return rc;
        }
        case VI_HDF_COMMIT: {
            int rc = hk_commit(c->queue);
            vi_signal(c);
            return rc;
        }
        case VI_HK_ACK: {
            struct hk_event e;
            memcpy(&e, r->path, sizeof e);
            return hk_ack(c, e.token);
        }
        default: return -EINVAL;
        }
    }
    if (c->hdf) {
        // HDF listens to complete SYN_REPORT frames. The reservation
        // survives a short user buffer or a copy fault until acknowledged.
        switch (op) {
        case VI_HDF_ENUM:
            if (c->index != VI_MAX || arg >= vi_devices.count)
                return -ENODEV;
            rep->caps = vi_devices.device[arg];
            memset(rep->caps.pressed, 0, sizeof rep->caps.pressed);
            memset(rep->caps.slots, 0, sizeof rep->caps.slots);
            memset(rep->caps.axes, 0, sizeof rep->caps.axes);
            return 0;
        case VI_HDF_POWER:
            if (c->index >= vi_devices.count || arg > 3)
                return -EINVAL;
            if (arg == 3)
                return vi_hdf_power[c->index];
            vi_hdf_power[c->index] = arg;
            if (arg == 1)
                for (struct vi_connection *p = vi_clients; p; p = p->next) {
                    if (!p->hdf || p->index != c->index)
                        continue;
                    p->stream.head = p->stream.tail = p->stream.ready = 0;
                    p->pending_count = 0;
                    vi_signal(p);
                }
            return 0;
        case VI_HDF_LISTEN:
            if (arg == 5) {
                if (c->listening && c->wakeups < VI_QUEUE)
                    ++c->wakeups;
            } else if (arg == 3 || arg == 4 || arg == 6) {
                c->listening = arg == 3;
                if (!c->listening) {
                    if (c->queue)
                        hk_stop(c);
                    c->stream.head = c->stream.ready = c->stream.tail = 0;
                    c->pending_count = c->wakeups = 0;
                }
                if (arg == 6)
                    c->revoked = 1;
            } else
                return -EINVAL;
            vi_signal(c);
            return 0;
        case VI_HDF_PEEK:
            if (!c->pending_count && c->stream.ready != c->stream.tail) {
                if (!c->pending) {
                    c->pending = calloc(VI_QUEUE, sizeof *c->pending);
                    if (!c->pending)
                        return -ENOMEM;
                }
                while (c->stream.tail != c->stream.ready) {
                    struct vi_event e = c->stream.ring[c->stream.tail];
                    c->stream.tail = (c->stream.tail + 1) & (VI_QUEUE - 1);
                    c->pending[c->pending_count++] = e;
                    if (!e.event.type && !e.event.code)
                        break;
                }
            }
            if (!c->pending_count) {
                if (c->wakeups)
                    --c->wakeups;
                vi_signal(c);
                return -207; // HDF_DEV_ERR_NODATA
            }
            memcpy(rep->frame, c->pending, c->pending_count * sizeof *c->pending);
            return (int)c->pending_count;
        case VI_HDF_COMMIT:
            if (!c->pending_count || c->pending_count != arg)
                return -EINVAL;
            vi_trace(4, c->index, c->pending_count);
            c->pending_count = 0;
            vi_signal(c);
            return 0;
        case VI_CAPS:
            if (c->index >= vi_devices.count)
                return -ENODEV;
            rep->caps = vi_devices.device[c->index];
            return 0;
        default:
            return -EINVAL;
        }
    }
    switch (op) {
    case VI_CAPS:
        rep->caps = vi_devices.device[c->index];
        return 0;
    case VI_READ: {
        int done = vi_pop(&c->stream, rep->events, arg);
        vi_signal(c);
        if (done > 0)
            vi_trace(2, c->index, done);
        for (int i = 0; i < done; ++i)
            vi_button(1, c->index, rep->events[i].event, r->peer.ids[0], 0);
#if FL_HOST_DISPLAY
        static unsigned reports;
        for (int i = 0; c->index == 2 && i < done && reports < 8192; ++i) {
            if (rep->events[i].event.type || rep->events[i].event.code) continue;
            unsigned slot = (c->stream.tail + VI_QUEUE - done + i) % VI_QUEUE;
            char line[144];
            int len = snprintf(line, sizeof line, "FL_TOUCH_SYN reader=%u in=%ld hub=%ld read=%ld\n",
                               r->peer.ids[0], (long)(c->syn[slot].ingress/1000),
                               (long)(c->syn[slot].dispatch/1000), (long)(zx_clock_get_monotonic()/1000));
            zx_debug_write(line,len);
            ++reports;
        }
#endif
        return done;
    }
    case VI_CLOCK: {
        int64_t real, mono;
        if (fl_realtime_sample(&real, &mono))
            return -EIO;
        int rc = vi_change_clock(&c->stream, arg, arg ? mono : real);
        vi_signal(c);
        return rc;
    }
    case VI_GRAB:
        if (arg && vi_held[c->index])
            return -EBUSY;
        if (!arg && vi_held[c->index] != id)
            return -EINVAL;
        vi_held[c->index] = arg ? id : 0;
        return 0;
    case VI_REVOKE:
        vi_release(c);
        c->revoked = 1;
        vi_signal(c);
        return 0;
    default: return -EINVAL;
    }
}
static void vi_reply_call(zx_handle_t server, const struct request *r) {
    struct vi_reply rep = {.txid = r->txid};
    zx_handle_t h = 0;
    mtx_lock(&vi_gate);
    rep.status = vi_service(server, r, &rep, &h);
    int rc = zx_channel_write(server, 0, &rep, sizeof rep, &h, !!h);
    if (rc && h) {
        zx_handle_close(h);
        if ((r->ticket & 255) == VI_OPEN)
            vi_disconnect(server, rep.status);
        else if ((r->ticket & 255) == VI_HK_IDLE)
            hk_release_idle(server);
    }
    mtx_unlock(&vi_gate);
}
static int vi_call(enum vi_op op, unsigned id, unsigned arg, int member, const struct hk_event *e, struct vi_reply *reply,
              zx_handle_t *out) {
    if (!registry)
        return -ENODEV;
    if (arg > 0xffffff)
        return -EINVAL;
    struct request req = {.bind = HUB_INPUT, .ticket = ((uint64_t)id << 32) | (arg << 8) | op};
    guest_ids(req.peer.ids, req.peer.ids + 1, req.peer.ids + 2);
    if (e)
        memcpy(req.path, e, sizeof *e);
    else
        req.path[0] = !!member;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
        .rd_bytes = reply, .rd_num_bytes = sizeof *reply, .rd_handles = out, .rd_num_handles = !!out};
    unsigned bytes, handles;
    int rc = zx_channel_call(registry, 0, zx_deadline_after(1000000000), &call, &bytes, &handles);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (bytes != sizeof *reply || handles != (unsigned)(out && reply->status > 0)) {
        if (handles && out)
            zx_handle_close(*out);
        return -EIO;
    }
    return reply->status;
}
int hub_input(enum vi_op op, unsigned id, unsigned arg, int member, struct vi_reply *reply,
              zx_handle_t *out) {
    return vi_call(op, id, arg, member, NULL, reply, out);
}
int hub_kevent(enum vi_op op, unsigned id, const struct hk_event *e, struct vi_reply *reply,
               zx_handle_t *out) {
    return vi_call(op, id, 0, 0, e, reply, out);
}
