// SPDX-License-Identifier: GPL-2.0-only
// Only the registry owner stores data. One lifetime per boot, no host paths.
#include <errno.h>
enum { HUB_NVE = -21, OEM_OPEN_RD = 4, OEM_OPEN_WR, OEM_OPEN_RDWR };
struct nve_message {
    struct request req;
    struct fl_nve_request item;
};
struct nve_reply {
    unsigned txid;
    int rc;
    struct fl_nve_request item;
};
static void reply_nve(zx_handle_t server, const struct nve_message *msg) {
    static struct fl_nve_store store;
    static int assigned;
    static zx_handle_t oem_volume;
    zx_handle_t view = ZX_HANDLE_INVALID;
    const struct peer_info *p = &msg->req.peer;
    struct nve_reply reply = {.txid = msg->req.txid, .rc = -EACCES};
    if (p->ids[0] && !p->domain[127]) {
        mtx_lock(&gate);
        switch (msg->req.ticket) {
        case OEM_OPEN_RD: case OEM_OPEN_WR: case OEM_OPEN_RDWR: {
            if (!fl_oem_allowed(p->ids[1], p->domain))
                break;
            // A sparse, initially zero VMO per registry lifetime. This is
            // independent of NVE, the boot image and every physical disk.
            if (!oem_volume && zx_vmo_create(FL_OEMINFO_BYTES, 0, &oem_volume)) {
                reply.rc = -ENOMEM;
                break;
            }
            zx_rights_t rights = ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER |
                                 ZX_RIGHT_INSPECT | ZX_RIGHT_MAP;
            if (msg->req.ticket != OEM_OPEN_WR)
                rights |= ZX_RIGHT_READ;
            if (msg->req.ticket != OEM_OPEN_RD)
                rights |= ZX_RIGHT_WRITE;
            reply.rc = zx_handle_duplicate(oem_volume, rights, &view) ? -ENOMEM : 0;
            break;
        }
        case NVE_OWNER:
            reply.rc = assigned;
            break;
        case NVE_ASSIGN:
            if (!p->ids[1] && (!strcmp(p->domain, "u:r:chipset_init:s0") ||
                (p->ids[0] == 1 && !strcmp(p->domain, "u:r:init:s0")))) {
                assigned = 1;
                reply.rc = 0;
            }
            break;
        case NVE_OPEN:
        case NVE_TRANSFER:
            if (assigned && p->ids[1] == 5004 && !strcmp(p->domain, "u:r:oeminfo_nvme:s0")) {
                reply.rc = 0;
                if (msg->req.ticket == NVE_TRANSFER) {
                    reply.item = msg->item;
                    reply.rc = fl_nve_access(&store, &reply.item);
                }
            }
            break;
        }
        mtx_unlock(&gate);
    }
    zx_channel_write(server, 0, &reply, sizeof reply, view ? &view : NULL, !!view);
}
static int nve_call(unsigned op, struct fl_nve_request *item, zx_handle_t *view) {
    if (!registry || (op == NVE_TRANSFER) != !!item)
        return -EINVAL;
    struct nve_message msg = {.req = {.bind = HUB_NVE, .ticket = op}};
    struct peer_info *p = &msg.req.peer;
    guest_ids(&p->ids[0], &p->ids[1], &p->ids[2]);
    if (strlen(guest_domain()) >= sizeof p->domain)
        return -EACCES;
    strcpy(p->domain, guest_domain());
    if (item)
        msg.item = *item;
    struct nve_reply reply;
    unsigned bytes, count;
    zx_channel_call_args_t args = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    args.rd_handles = view;
    args.rd_num_handles = !!view;
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &args, &bytes, &count);
    if (rc || bytes != sizeof reply || count != (unsigned)(view && !reply.rc)) {
        if (!rc && count && view)
            zx_handle_close(*view);
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    }
    if (!reply.rc && item && item->nv_operation == FL_NVE_READ)
        *item = reply.item;
    return reply.rc;
}
int hub_nve(unsigned op, struct fl_nve_request *item) {
    return op <= NVE_TRANSFER ? nve_call(op, item, NULL) : -EINVAL;
}
int hub_oeminfo(unsigned mode, zx_handle_t *view) {
    if (!view || mode > 2)
        return -EINVAL;
    *view = ZX_HANDLE_INVALID;
    return nve_call(OEM_OPEN_RD + mode, NULL, view);
}
