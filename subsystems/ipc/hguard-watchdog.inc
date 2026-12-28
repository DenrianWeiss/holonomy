// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/hguard-watchdog.h"
enum { HUB_HG_WATCHDOG = -50 };
static struct hg_wd wd_device;
static zx_handle_t wd_event;
static void wd_tick(zx_time_t now) {
    int event = hg_wd_event(&wd_device, now);
    if (event) {
        const char *msg = event == 1 ? "FL_WATCHDOG pretimeout\n" : "FL_WATCHDOG expired\n";
        zx_debug_write(msg, strlen(msg));
    }
}

// One supervisor timer survives unexpected loss of the client. No polling,
// Linux thread, host watchdog or board reset operation is required.
static int wd_wait(void *unused) {
    (void)unused;
    for (;;) {
        mtx_lock(&gate);
        wd_tick(zx_clock_get_monotonic());
        zx_time_t deadline = hg_wd_next(&wd_device);
        zx_object_signal(wd_event, ZX_USER_SIGNAL_0, 0);
        mtx_unlock(&gate);
        int rc = zx_object_wait_one(wd_event, ZX_USER_SIGNAL_0, deadline, NULL);
        if (rc && rc != ZX_ERR_TIMED_OUT) {
            mtx_lock(&gate);
            zx_handle_close(wd_event);
            wd_event = 0;
            wd_device = (struct hg_wd){0};
            mtx_unlock(&gate);
            const char msg[] = "FL_WATCHDOG timer failure\n";
            zx_debug_write(msg, sizeof msg - 1);
            return 1;
        }
    }
}
static int wd_command(zx_handle_t server, unsigned op, unsigned *value) {
    mtx_lock(&gate);
    if (!wd_event && op == HG_WD_OPEN) {
        thrd_t t;
        if (zx_event_create(0, &wd_event) || thrd_create(&t, wd_wait, NULL) != thrd_success) {
            if (wd_event)
                zx_handle_close(wd_event);
            wd_event = 0;
            mtx_unlock(&gate);
            return -ENOMEM;
        }
        thrd_detach(t);
    }
    zx_time_t now = zx_clock_get_monotonic();
    wd_tick(now);
    int rc = hg_wd_action(&wd_device, server, op, value, now);
    if (!rc && wd_event)
        zx_object_signal(wd_event, 0, ZX_USER_SIGNAL_0);
    mtx_unlock(&gate);
    return rc;
}

struct wd_reply { unsigned txid; int rc; unsigned value; };
static void reply_watchdog(zx_handle_t server, const struct request *req) {
    struct wd_reply r = {.txid = req->txid, .rc = -EACCES, .value = req->ticket >> 32};
    if (req->peer.ids[0] && !req->peer.domain[127] &&
        hg_watchdog_subject(req->peer.ids[1], req->peer.ids[2], req->peer.domain))
        r.rc = wd_command(server, (unsigned)req->ticket, &r.value);
    zx_channel_write(server, 0, &r, sizeof r, NULL, 0);
}
int hub_hg_watchdog(unsigned cmd, unsigned *value) {
    if (!registry)
        return -ENODEV;
    struct request req = {.bind = HUB_HG_WATCHDOG, .ticket = cmd | ((uint64_t)*value << 32)};
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    if (strlen(guest_domain()) >= sizeof req.peer.domain)
        return -EACCES;
    strcpy(req.peer.domain, guest_domain());
    struct wd_reply r;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &r, .rd_num_bytes = sizeof r};
    unsigned bytes, handles;
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof r || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (!r.rc)
        *value = r.value;
    return r.rc;
}
