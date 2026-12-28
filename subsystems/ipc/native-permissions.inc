// SPDX-License-Identifier: GPL-2.0-only
#include "../access-token/permissions.h"
enum { HUB_NATIVE_LOOKUP = -30, HUB_PERMISSION_BIT = -35 };
struct permission_reply { unsigned txid; int status; struct fl_permission_data row; };
static struct fl_native_table native_permissions;
static struct fl_hap_table hap_permissions;

int hub_native_register(struct fl_permission_data *row) {
    if (!registry_owner || !registry)
        return -EACCES;
    mtx_lock(&gate);
    int rc = fl_native_record(&native_permissions, row, 1);
    mtx_unlock(&gate);
    return rc;
}

static int lookup_permissions(struct fl_permission_data *row) {
    mtx_lock(&gate);
    int rc = fl_is_boot_token(row->token)
                 ? fl_native_record(&native_permissions, row, 0)
                 : fl_hap_record(&hap_permissions, row, 0, 0, 0);
    mtx_unlock(&gate);
    return rc;
}

static int spm_spawn_permissions(const struct peer_info *, struct fl_permission_data *);
static void reply_permission(zx_handle_t server, const struct request *req) {
    struct permission_reply reply = {.txid = req->txid, .status = -EINVAL};
    reply.row.token = (uint32_t)req->ticket;
    const struct peer_info *peer = &req->peer;
    reply.status = -EACCES;
    if (reply.row.token == (uint32_t)(req->ticket >> 32) ||
        (peer->ids[0] == 1 && !peer->ids[1] &&
         !strncmp(peer->domain, "u:r:init:s0", sizeof peer->domain)) ||
        (peer->ids[1] == 3020 &&
         !strncmp(peer->domain, "u:r:accesstoken_service:s0", sizeof peer->domain))) {
        reply.status = lookup_permissions(&reply.row);
    } else {
        reply.status = spm_spawn_permissions(peer, &reply.row);
    }
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_native_lookup(struct fl_permission_data *row, unsigned caller) {
    if (!registry)
        return -ENODEV;
    struct request request = {.bind = HUB_NATIVE_LOOKUP, .ticket = ((uint64_t)caller << 32) | row->token};
    guest_ids(&request.peer.ids[0], &request.peer.ids[1], &request.peer.ids[2]);
    snprintf(request.peer.domain, sizeof request.peer.domain, "%s", guest_domain());
    struct permission_reply reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &request, .wr_num_bytes = sizeof request,
                                  .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(2000000000LL), &call, &bytes, &handles);
    if (rc || handles || bytes != sizeof reply || reply.row.token != row->token || reply.status > 0)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (!reply.status)
        *row = reply.row;
    return reply.status;
}

enum { HUB_HAP_UPDATE = -34 };
struct hap_message {
    struct request req;
    unsigned cmd, code, granted;
    struct fl_permission_data row;
};
struct hap_reply { unsigned txid; int status; };

// GET_PERMISSION checks a single operation for a specified subject. Never
// send the underlying bitmap to an observer of another task.
static void reply_permission_bit(zx_handle_t server, const struct request *req) {
    unsigned code = req->ticket >> 32;
    struct fl_permission_data row = {.token = (uint32_t)req->ticket};
    struct hap_reply reply = {req->txid, -EINVAL};
    if (code < 2048) {
        int rc = lookup_permissions(&row);
        reply.status = rc == -ENOENT ? -ENODATA : rc ? rc : fl_permission_test(&row, code);
    }
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_permission_bit(unsigned token, unsigned code) {
    if (code >= 2048)
        return -EINVAL;
    if (!registry)
        return -ENODEV;
    struct request req = {.bind = HUB_PERMISSION_BIT, .ticket = ((uint64_t)code << 32) | token};
    struct hap_reply reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                  .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(2000000000LL), &call, &bytes, &handles);
    if (rc || handles || bytes != sizeof reply || reply.status > 1)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return reply.status;
}

static void reply_hap(zx_handle_t server, struct hap_message *msg) {
    const struct peer_info *peer = &msg->req.peer;
    struct hap_reply reply = {msg->req.txid, -EACCES};
    if (msg->cmd && peer->ids[0] > 1 && peer->ids[1] == 3020 &&
        !strncmp(peer->domain, "u:r:accesstoken_service:s0", sizeof peer->domain)) {
        mtx_lock(&gate);
        // OH InitNativeTokenInfos replays the native grants through the
        // same ADD ioctl used for HAPs. Accept an exact replay only. Init
        // retains sole ownership of both the native and shell boot tables.
        if (msg->cmd == FL_HAP_ADD && fl_is_boot_token(msg->row.token)) {
            struct fl_permission_data boot = {.token = msg->row.token};
            reply.status = fl_native_record(&native_permissions, &boot, 0);
            if (!reply.status && memcmp(&boot, &msg->row, sizeof boot))
                reply.status = -EEXIST;
            static unsigned replay[2];
            unsigned n = ++replay[!!reply.status];
            if (!(n & (n - 1))) {
                char line[88];
                snprintf(line, sizeof line, "FL_NATIVE_REPLAY rc=%d samples=%u\n", reply.status, n);
                zx_debug_write(line, strlen(line));
            }
        } else {
            reply.status = fl_hap_record(&hap_permissions, &msg->row, msg->cmd, msg->code, msg->granted);
        }
        mtx_unlock(&gate);
    }
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_hap_update(unsigned cmd, const struct fl_permission_data *row, unsigned code, unsigned grant) {
    if (!registry)
        return -ENODEV;
    struct hap_message msg = {.req.bind = HUB_HAP_UPDATE, .cmd = cmd, .row = *row,
                              .code = code, .granted = grant};
    guest_ids(&msg.req.peer.ids[0], &msg.req.peer.ids[1], &msg.req.peer.ids[2]);
    snprintf(msg.req.peer.domain, sizeof msg.req.peer.domain, "%s", guest_domain());
    struct hap_reply reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                  .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(2000000000LL), &call, &bytes, &handles);
    if (rc || handles || bytes != sizeof reply || reply.status > 0)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return reply.status;
}
