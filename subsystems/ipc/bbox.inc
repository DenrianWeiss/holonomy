// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/bbox-memcheck.h"
enum { HUB_BBOX = -56 };
struct bbox_answer { unsigned txid; int status; char data[BBOX_REPLY]; };
static void reply_bbox(zx_handle_t ch, const struct request *req) {
    struct bbox_answer a = {.txid = req->txid, .status = -EACCES};
    unsigned id = (unsigned)req->ticket, value = req->ticket >> 32;
    if (!req->peer.domain[sizeof req->peer.domain - 1] &&
        bbox_authorized(req->peer.ids[1], req->peer.domain, id == BBOX_DMA || id == BBOX_RAB)) {
        if (!bbox_volume_valid(id, value, sizeof a.data))
            a.status = -EINVAL;
        else
            a.status = volume_channel ? volume_op(FL_VOLUME_BBOX, id, value, a.data, sizeof a.data) : -ENODEV;
    }
    zx_channel_write(ch, 0, &a, sizeof a, NULL, 0);
}
int hub_bbox_memcheck(unsigned type, unsigned limit, char reply[BBOX_REPLY]) {
    struct request r = {.bind = HUB_BBOX, .ticket = ((uint64_t)limit << 32) | type};
    if (!registry || !reply || strlen(guest_domain()) >= sizeof r.peer.domain ||
        !bbox_volume_valid(type, limit, BBOX_REPLY))
        return -EINVAL;
    guest_ids(&r.peer.ids[0], &r.peer.ids[1], &r.peer.ids[2]);
    strcpy(r.peer.domain, guest_domain());
    struct bbox_answer a;
    unsigned bytes, handles;
    zx_channel_call_args_t args = {.wr_bytes = &r, .wr_num_bytes = sizeof r,
                                  .rd_bytes = &a, .rd_num_bytes = sizeof a};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &args, &bytes, &handles);
    if (rc || handles || bytes != sizeof a || a.status > 0 || a.status < -4095)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (!a.status)
        memcpy(reply, a.data, sizeof a.data);
    return a.status;
}
