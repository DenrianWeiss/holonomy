// SPDX-License-Identifier: GPL-2.0-only
#include "directory-inspect.inc"

enum { HUB_EL5_INSPECT = -43 };
struct el5_inspect_request {
    struct request req;
    struct hub_dir dir;
    uint8_t id[8];
    unsigned verify_only;
};

static int inspect_el5_request(zx_handle_t server, const struct directory_peer *client,
                               const struct el5_inspect_request *m) {
    if (m->verify_only > 1 || m->req.path[511] || m->req.ticket || m->req.peer.ids[0] >= FL_PID_LIMIT)
        return -EACCES;
    if (!volume_channel)
        return -ENODEV;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(server, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -EIO;
    return directory_el5(client, &m->req.peer, info.koid, m->req.path, &m->dir, m->id, m->verify_only);
}

static int hub_el5_policy(const char *path, const uint8_t id[8], const struct hub_dir *dir, unsigned verify_only) {
    struct el5_inspect_request m = {.req.bind = HUB_EL5_INSPECT};
    if (!registry)
        return -ENODEV;
    if (!path || !dir || !id || strnlen(path, sizeof m.req.path) == sizeof m.req.path ||
        !dir->label[0] || dir->label[255])
        return -EINVAL;
    guest_ids(&m.req.peer.ids[0], &m.req.peer.ids[1], &m.req.peer.ids[2]);
    strcpy(m.req.peer.domain, guest_domain());
    if (!fl_el5_target(path) || directory_role(&m.req.peer) != DIRECTORY_INSTALLER ||
        !directory_image(&m.req.peer, exe_path))
        return -EACCES;
    strcpy(m.req.path, path);
    m.dir = *dir;
    m.verify_only = verify_only;
    memcpy(m.id, id, 8);
    struct directory_label_result reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &m, .wr_num_bytes = sizeof m,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(FL_VOLUME_TRANSACTION_NS),
                             &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return reply.status;
}

int hub_el5_apply(const char *path, const uint8_t id[8], const struct hub_dir *dir) {
    return hub_el5_policy(path, id, dir, 0);
}

int hub_el5_verify(const char *path, const uint8_t id[8], const struct hub_dir *dir) {
    return hub_el5_policy(path, id, dir, 1);
}
