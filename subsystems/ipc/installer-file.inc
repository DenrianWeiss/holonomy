// SPDX-License-Identifier: GPL-2.0-only
#include "installer-index.inc"
enum { HUB_INSTALLER_STAT = -44, HUB_INSTALLER_UNLINK = -45 };

static zx_koid_t installer_publisher(zx_handle_t server) {
    zx_info_handle_basic_t info;
    return zx_object_get_info(server, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ?
           0 : info.koid;
}

static void reply_installer_file(zx_handle_t server, const struct directory_peer *client,
                                 const struct request *req) {
    struct bundle_reply reply = {.txid = req->txid, .status = -EINVAL};
    if (!req->path[511] && !req->ticket) {
        zx_koid_t publisher = installer_publisher(server);
        uint64_t retired = 0;
        // gate protects bundle index unlink; native object unlink runs after
        // releasing gate with no volume_lock held.
        mtx_lock(&gate);
        reply.status = publisher ? installer_index_file(client, &req->peer, publisher, req->path,
                       req->bind == HUB_INSTALLER_UNLINK, &reply, &retired) : -EIO;
        mtx_unlock(&gate);
#ifdef FL_CORE_IMAGES
        volume_drop(retired);
#endif
    }
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_installer_file(const char *path, int remove, uint64_t *size, unsigned *mode) {
    struct request req = {.bind = remove ? HUB_INSTALLER_UNLINK : HUB_INSTALLER_STAT};
    if (!path || (remove != 0 && remove != 1) || (!remove && (!size || !mode)))
        return -EINVAL;
    if (!registry)
        return -ENODEV;
    if (strlen(path) >= sizeof req.path)
        return -ENAMETOOLONG;
    if (!hub_bundle_path(path) || strlen(guest_domain()) >= sizeof req.peer.domain)
        return -EACCES;
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    strcpy(req.peer.domain, guest_domain());
    if (directory_role(&req.peer) != DIRECTORY_INSTALLER || !directory_image(&req.peer, exe_path))
        return -EACCES;
    strcpy(req.path, path);
    struct bundle_reply reply;
    unsigned bytes, count;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
#ifdef FL_CORE_IMAGES
    zx_duration_t timeout = FL_VOLUME_TRANSACTION_NS;
#else
    zx_duration_t timeout = 2000000000LL;
#endif
    int rc = zx_channel_call(registry, 0, zx_deadline_after(timeout), &call, &bytes, &count);
    if (rc || bytes != sizeof reply || count)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (reply.status)
        return reply.status;
    if (!remove) {
        if (reply.mode >> 12 != 8 || !(reply.mode & 4))
            return -EIO;
        *size = reply.size;
        *mode = reply.mode;
    }
    return 0;
}
