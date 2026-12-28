// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/hguard.h"
enum { HUB_HGUARD = -49 };
struct hg_reply { unsigned txid; int rc; unsigned mode, gid; };
_Static_assert(sizeof(struct hg_item) <= sizeof(((struct request *)0)->path), "hguard request");

// This software watchdog is owned by the connection, not by an open
// descriptor. A normal kick opens and closes the node on every heartbeat.
// Report missed deadlines once per interval. No hardware reset is issued.
static void hg_check(struct hg_timer *t, zx_time_t now) {
    if (hg_expired(t, now)) {
        char msg[104];
        int n = snprintf(msg, sizeof msg, "FL_HGUARD timeout pid=%u seconds=%u missed=%llu\n",
                         t->pid, t->timeout, (unsigned long long)t->late);
        if (n > 0 && (size_t)n < sizeof msg)
            zx_debug_write(msg, n);
    }
}
static void reply_hguard(zx_handle_t server, const struct request *req, struct hg_timer *timer) {
    static struct hg_meta meta[HG_COUNT] = {[HG_HM] = {0600, 0}, [HG_LINUX] = {0600, 0}};
    struct hg_reply r = {.txid = req->txid, .rc = -EINVAL};
    struct hg_item op;
    memcpy(&op, req->path, sizeof op);
    unsigned pid = req->peer.ids[0], uid = req->peer.ids[1];
    const char *domain = req->peer.domain;
    if (!req->ticket && pid && !domain[127] && op.node && op.node < HG_COUNT) {
        if (op.node == HG_TIMEOUT) {
            int init = !uid && (!strcmp(domain, "u:r:init:s0") ||
                       !strcmp(domain, "u:r:chipset_init:s0") || (pid == 1 && !*domain));
            if (op.action == HG_META) {
                r.mode = 0644;
                r.rc = 0;
            } else if (op.action == HG_COMMAND && (op.gid == HG_TIMEOUT_GET ||
                       (op.gid == HG_TIMEOUT_SET && init))) {
                r.rc = volume_channel ? volume_op(FL_VOLUME_HUNG, op.gid, op.value, &r.mode,
                                                  sizeof r.mode) : -ENODEV;
            } else
                r.rc = -EACCES;
        } else if (op.action == HG_COMMAND) {
            if (!op.command[sizeof op.command - 1]) {
                zx_time_t now = zx_clock_get_monotonic();
                hg_check(timer, now);
                int64_t lag = now - timer->deadline;
                int late = timer->reported && timer->timeout && !strncmp(op.command, "kick,", 5);
                r.rc = hg_apply(timer, pid, hg_role(pid, uid, domain), op.node, op.command, now);
                if (!r.rc && late && (timer->late <= 4 || !(timer->late & (timer->late - 1)))) {
                    char line[120];
                    int n = snprintf(line, sizeof line,
                        "FL_HGUARD resume pid=%u late_us=%lld missed=%llu\n", pid,
                        (long long)(lag / 1000), (unsigned long long)timer->late);
                    if (n > 0 && (size_t)n < sizeof line)
                        zx_debug_write(line, n);
                }
            }
        } else {
            int init = !uid && (!strcmp(domain, "u:r:init:s0") || (pid == 1 && !*domain));
            mtx_lock(&gate);
            r.rc = hg_metadata(&meta[op.node], &op, init);
            mtx_unlock(&gate);
            r.mode = op.value;
            r.gid = op.gid;
        }
    }
    zx_channel_write(server, 0, &r, sizeof r, NULL, 0);
}
int hub_hguard(struct hg_item *op) {
    if (!registry)
        return -ENODEV;
    struct request req = {.bind = HUB_HGUARD};
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    if (strlen(guest_domain()) >= sizeof req.peer.domain)
        return -EACCES;
    strcpy(req.peer.domain, guest_domain());
    memcpy(req.path, op, sizeof *op);
    struct hg_reply r;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &r, .rd_num_bytes = sizeof r};
    unsigned bytes, handles;
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof r || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (!r.rc && (op->action == HG_META || op->node == HG_TIMEOUT)) {
        op->value = r.mode;
        op->gid = r.gid;
    }
    return r.rc;
}
