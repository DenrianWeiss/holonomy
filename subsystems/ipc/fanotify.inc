// SPDX-License-Identifier: GPL-2.0-only
#include "fanotify-queue.inc"
static void reply_fan(zx_handle_t server, struct fan_request *r) {
    struct fan_reply reply = {.txid = r->req.txid};
    zx_handle_t h = 0;
    mtx_lock(&fan_gate);
    reply.status = fan_service(server, r, &reply.record, &h);
    mtx_unlock(&fan_gate);
    unsigned bytes = (r->op == HF_READ || r->op == HF_HANDLE) && !reply.status ? sizeof reply : offsetof(struct fan_reply, record);
    zx_channel_write(server, 0, &reply, bytes, &h, !!h);
}
int hub_fan(enum hub_fan_op op, unsigned group, unsigned flags, unsigned mask,
            const char *path, const char *dest, struct hub_fan_record *event, zx_handle_t *rx) {
    if (!registry)
        return -ENODEV;
    struct fan_request req = {.req.bind = HUB_FAN, .op = op, .group = group, .flags = flags, .mask = mask};
    if (op == HF_PERMISSION) {
        if (!event || !rx)
            return -EINVAL;
        req.req.ticket = event->mask; // VMO koid, independent of sender fd
        event = NULL;
    }
    guest_ids(req.req.peer.ids, req.req.peer.ids + 1, req.req.peer.ids + 2);
    if ((path && strlen(path) >= sizeof req.req.path) || (dest && strlen(dest) >= sizeof req.dest))
        return -ENAMETOOLONG;
    if (path)
        strcpy(req.req.path, path);
    if (dest)
        strcpy(req.dest, dest);
    struct fan_reply reply;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req, .rd_bytes = &reply,
        .rd_num_bytes = sizeof reply, .rd_handles = rx, .rd_num_handles = !!rx};
    unsigned bytes, handles;
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (bytes != (event && !reply.status ? sizeof reply : offsetof(struct fan_reply, record)) ||
        handles != (unsigned)(rx && reply.status > 0)) {
        if (rx && handles)
            zx_handle_close(*rx);
        return -EIO;
    }
    if (event && !reply.status)
        *event = reply.record;
    return reply.status;
}
