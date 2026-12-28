// SPDX-License-Identifier: GPL-2.0-only
#include "usb-view.h"
enum { USB_REQUEST = -16 };
struct usb_message {
    struct request req;
    struct fl_usb_op op;
};
struct usb_response {
    unsigned txid;
    int result;
    struct fl_usb_op op;
};
#include "usb-functionfs.inc"
static int usb_access(const struct usb_message *msg) {
    const struct peer_info *peer = &msg->req.peer;
    if (!peer->ids[0] || peer->domain[127])
        return -EACCES;
    int rc = fl_usb_validate(&msg->op);
    if (rc)
        return rc;
    if (!peer->ids[1] && (!*peer->domain || !strcmp(peer->domain, "u:r:init:s0") ||
                          !strcmp(peer->domain, "u:r:chipset_init:s0")))
        return 0;
    if (msg->op.action == USB_LOOKUP ||
        (fl_net_dir(msg->op.node) && msg->op.action == USB_LIST))
        return 0;
    if (peer->ids[1] == 3023 && !strcmp(peer->domain, "u:r:usb_host:s0") &&
        (msg->op.action == USB_READ || msg->op.action == USB_LIST || msg->op.action == USB_LOOKUP))
        return 0;
    return -EACCES;
}
static void reply_usb(zx_handle_t server, const struct usb_message *msg) {
    if (msg->op.action >= FFS_MOUNT) {
        struct usb_response reply = {.txid = msg->req.txid, .op = msg->op};
        zx_handle_t send = 0;
        reply.result = ffs_dispatch(&msg->req.peer, &reply.op, &send);
        zx_channel_write(server, 0, &reply, sizeof reply, send ? &send : NULL, !!send);
        return;
    }
    struct usb_response rep = {.txid = msg->req.txid, .result = usb_access(msg)};
    if (!rep.result) {
        rep.op = msg->op;
        if (!volume_channel)
            rep.result = -ENODEV;
        else
            rep.result = (int)volume_op(16, 1, 0, &rep.op, sizeof rep.op);
    }
    zx_channel_write(server, 0, &rep, sizeof rep, NULL, 0);
}
int hub_usb(struct fl_usb_op *q) {
    if (!q || !registry)
        return -EINVAL;
    struct usb_message msg = {.req = {.bind = USB_REQUEST}, .op = *q};
    struct peer_info *p = &msg.req.peer;
    guest_ids(&p->ids[0], &p->ids[1], &p->ids[2]);
    if (strlen(guest_domain()) >= sizeof p->domain)
        return -EACCES;
    strcpy(p->domain, guest_domain());
    int rc = usb_access(&msg);
    if (rc)
        return rc;
    struct usb_response reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (reply.result)
        return reply.result;
    if (reply.op.node != q->node || reply.op.action != q->action || reply.op.len > q->len)
        return -EIO;
    *q = reply.op;
    return 0;
}
