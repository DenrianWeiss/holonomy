// SPDX-License-Identifier: GPL-2.0-only
// The boot registry is created in PID 1's private workspace. Reopen the
// current inode for the access-token service, retaining old open handles
// across rename. No directory listing or generic parameter endpoint.
enum { HUB_NATIVE_FILE_OPEN = -36 };
static struct {
    zx_handle_t vmo;
    uint64_t size;
    unsigned mode;
} native_file;
struct native_file_reply {
    unsigned txid, mode;
    uint64_t size;
};
static const zx_rights_t native_read_rights =
    ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_INSPECT | ZX_RIGHT_TRANSFER | ZX_RIGHT_GET_PROPERTY;

int hub_native_file_publish(zx_handle_t vmo, uint64_t size, unsigned mode, unsigned owner, unsigned group) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (!registry_owner || !registry || pid != 1 || uid || strcmp(guest_domain(), "u:r:init:s0"))
        return -EACCES;
    int rc = 0;
    zx_handle_t next = 0;
    uint64_t capacity;
    if (vmo && (owner || group != 3020 || mode >> 12 != 8 || !(mode & 0040)))
        rc = -EACCES;
    else if (vmo && (zx_vmo_get_size(vmo, &capacity) || capacity < size ||
                     zx_handle_duplicate(vmo, native_read_rights | ZX_RIGHT_DUPLICATE, &next)))
        rc = -EIO;
    // Permission revocation must also withdraw the previously published name.
    mtx_lock(&gate);
    if (native_file.vmo)
        zx_handle_close(native_file.vmo);
    native_file.vmo = next;
    native_file.size = next ? size : 0;
    native_file.mode = next ? mode : 0;
    mtx_unlock(&gate);
    return rc;
}

static void reply_native_file(zx_handle_t server, const struct request *req) {
    struct native_file_reply reply = {.txid = req->txid};
    zx_handle_t handle = 0;
    if (req->peer.ids[0] > 1 && req->peer.ids[1] == 3020 &&
        !strncmp(req->peer.domain, "u:r:accesstoken_service:s0", sizeof req->peer.domain)) {
        mtx_lock(&gate);
        if (native_file.vmo && !zx_handle_duplicate(native_file.vmo, native_read_rights, &handle)) {
            reply.size = native_file.size;
            reply.mode = native_file.mode;
        }
        mtx_unlock(&gate);
    }
    zx_channel_write(server, 0, &reply, sizeof reply, &handle, !!handle);
}

zx_handle_t hub_native_file_open(uint64_t *size, unsigned *mode) {
    if (!registry)
        return 0;
    struct request request = {.bind = HUB_NATIVE_FILE_OPEN};
    guest_ids(&request.peer.ids[0], &request.peer.ids[1], &request.peer.ids[2]);
    snprintf(request.peer.domain, sizeof request.peer.domain, "%s", guest_domain());
    struct native_file_reply reply;
    unsigned bytes, count;
    zx_handle_t handle = 0;
    zx_channel_call_args_t call = {.wr_bytes = &request, .wr_num_bytes = sizeof request,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply, .rd_handles = &handle, .rd_num_handles = 1};
    if (zx_channel_call(registry, 0, zx_deadline_after(2000000000LL), &call, &bytes, &count))
        return 0;
    if (count != 1 || bytes != sizeof reply) {
        if (handle)
            zx_handle_close(handle);
        return 0;
    }
    *size = reply.size;
    *mode = reply.mode;
    return handle;
}
