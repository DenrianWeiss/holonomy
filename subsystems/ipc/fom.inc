// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/fom.h"
enum { HUB_FOM = -47 };
struct fom_reply { unsigned txid; int status; uint32_t uid, gid, value; };
_Static_assert(sizeof(struct fom_op) <= sizeof(((struct request *)0)->path), "FOM request");
static void reply_fom(zx_handle_t server, const struct request *req) {
    static struct fom_state state;
    struct fom_reply reply = {.txid = req->txid, .status = -EACCES};
    if (req->peer.ids[0] && !req->peer.domain[127] && !req->ticket) {
        struct fom_op op;
        memcpy(&op, req->path, sizeof op);
        mtx_lock(&gate);
        reply.status = fom_apply(&state, &op, req->peer.ids[1], req->peer.ids[2], req->peer.domain);
        mtx_unlock(&gate);
        if (!reply.status) {
            reply.uid = op.uid;
            reply.gid = op.gid;
            reply.value = op.value;
        }
    }
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}
int hub_fom(struct fom_op *op) {
    if (!registry)
        return -ENODEV;
    struct request req = {.bind = HUB_FOM};
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    if (strlen(guest_domain()) >= sizeof req.peer.domain)
        return -EACCES;
    strcpy(req.peer.domain, guest_domain());
    memcpy(req.path, op, sizeof *op);
    struct fom_reply reply;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    unsigned bytes, handles;
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (!reply.status) {
        op->uid = reply.uid;
        op->gid = reply.gid;
        op->value = reply.value;
    }
    return reply.status;
}
