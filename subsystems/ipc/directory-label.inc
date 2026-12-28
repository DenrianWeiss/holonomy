// SPDX-License-Identifier: GPL-2.0-only
// Only the runner can send these messages. It verifies CAP_FOWNER and the
// loaded policy before requesting a private ext4 directory label change.
enum { HUB_DIRECTORY_LABEL = -33 };
struct directory_label_request {
    struct request req;
    unsigned owner;
    char old[256], label[256];
};
struct directory_label_result { unsigned txid; int status; };

static int change_directory_label(zx_handle_t server, struct directory_peer *client, const struct directory_label_request *m) {
    const struct request *req = &m->req;
    if (req->peer.ids[0] <= 1 || req->peer.ids[0] >= FL_PID_LIMIT ||
        req->peer.ids[1] != 3060 || req->peer.domain[127] ||
        strcmp(req->peer.domain, "u:r:installs:s0") || req->path[511] ||
        !hub_install_directory(req->path) ||
        !m->old[0] || m->old[255] || !m->label[0] || m->label[255])
        return -EACCES;
    if (!volume_channel)
        return -ENODEV;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(server, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -EIO;
    int rc = directory_authorize(client, &req->peer, info.koid);
    return rc ? rc : directory_commit_label(info.koid, req->path, m->owner, m->old, m->label);
}

int hub_directory_relabel(const char *path, unsigned owner, const char *old, const char *label) {
    struct directory_label_request m = {.req.bind = HUB_DIRECTORY_LABEL, .owner = owner};
    if (!registry || !path || !old || !label || strlen(path) >= sizeof m.req.path ||
        strlen(old) >= sizeof m.old || strlen(label) >= sizeof m.label)
        return -EINVAL;
    strcpy(m.req.path, path);
    strcpy(m.old, old);
    strcpy(m.label, label);
    guest_ids(&m.req.peer.ids[0], &m.req.peer.ids[1], &m.req.peer.ids[2]);
    strcpy(m.req.peer.domain, guest_domain());
#ifdef FL_CHILD
    if (!directory_image(&m.req.peer, exe_path))
        return -EACCES;
#endif
    struct directory_label_result reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &m, .wr_num_bytes = sizeof m,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = directory_call(DIR_RELABEL, registry, FL_VOLUME_TRANSACTION_NS, &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return reply.status;
}
