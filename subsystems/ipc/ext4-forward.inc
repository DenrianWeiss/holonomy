// SPDX-License-Identifier: GPL-2.0-only
// Shared supervisor ext4 transport. PID 1 uses its private channel directly;
// other guest runners send bounded metadata/IO requests through the hub thread.
enum { HUB_EXT4_REQUEST = -70 };
struct ext4_hub_msg {
    struct request req;
    uint32_t op, pad;
    uint64_t id, off, len;
    unsigned char bytes[FL_VOLUME_BULK_IO];
};
struct ext4_hub_reply {
    uint32_t txid;
    int32_t result;
    unsigned char bytes[FL_VOLUME_BULK_IO];
};
#define EXT4_HUB_REQ_BYTES (offsetof(struct ext4_hub_msg, bytes))
#define EXT4_HUB_REP_BYTES (offsetof(struct ext4_hub_reply, bytes))
_Static_assert(FL_EXT4_BULK_SIZE == FL_VOLUME_BULK_IO, "ext4 bulk size matches channel buffer");

// Per-call scratch avoids holding a process-wide lock across a channel
// wait. Do not charge every idle thread a 32 KiB TLS allocation.
struct ext4_exchange {
    struct ext4_hub_msg msg;
    struct ext4_hub_reply reply;
};

long hub_ext4_rpc(unsigned op, uint64_t id, uint64_t off, void *buf, size_t len) {
    if (!fl_ext4_valid(op, id, off, len) || (!buf && (len || fl_ext4_fixed_reply(op) || op == FL_EXT4_READLINK)))
        return -EINVAL;
    if (volume_channel)
        return fl_volume_call(volume_channel, op, id, off, buf, len);
    if (!registry)
        return -ENODEV;
    struct ext4_exchange *exchange = malloc(sizeof *exchange);
    if (!exchange)
        return -ENOMEM;
    struct ext4_hub_msg *msg = &exchange->msg;
    struct ext4_hub_reply *rep = &exchange->reply;
    memset(msg, 0, EXT4_HUB_REQ_BYTES);
    msg->req.bind = HUB_EXT4_REQUEST;
    guest_ids(&msg->req.peer.ids[0], &msg->req.peer.ids[1], &msg->req.peer.ids[2]);
    const char *dom = guest_domain();
    if (!dom || strlen(dom) >= sizeof msg->req.peer.domain) {
        free(exchange);
        return -EACCES;
    }
    strcpy(msg->req.peer.domain, dom);
    msg->op = op;
    msg->id = id;
    msg->off = off;
    msg->len = len;
    if (fl_ext4_input(op) && len)
        memcpy(msg->bytes, buf, len);
    uint32_t wr = (uint32_t)(EXT4_HUB_REQ_BYTES + (fl_ext4_input(op) ? len : 0));
    zx_channel_call_args_t call = {.wr_bytes = msg, .wr_num_bytes = wr,
                                   .rd_bytes = rep, .rd_num_bytes = sizeof *rep};
    uint32_t bytes = 0, handles = 0;
    int st = zx_channel_call(registry, 0,
                             zx_deadline_after(FL_VOLUME_FILE_TIMEOUT_NS + 5000000000LL),
                             &call, &bytes, &handles);
    long result = -EIO;
    if (st == ZX_ERR_TIMED_OUT)
        result = -ETIMEDOUT;
    else if (!st && !handles && bytes >= EXT4_HUB_REP_BYTES && bytes <= sizeof *rep) {
        size_t payload = fl_ext4_size_query(op, msg->bytes) ? 0 : fl_ext4_var_reply(op) && rep->result > 0 ? (size_t)rep->result :
                         (!rep->result ? fl_ext4_fixed_reply(op) : 0);
        if (bytes == EXT4_HUB_REP_BYTES + payload &&
            fl_ext4_valid_result(op, len, rep->result) &&
            (!payload || buf)) {
            result = rep->result;
            if (payload)
                memcpy(buf, rep->bytes, payload);
        }
    }
    free(exchange);
    return result;
}

static void reply_ext4(zx_handle_t server, const struct ext4_hub_msg *msg, uint32_t bytes,
                       unsigned received_count, zx_handle_t *handles) {
    int malformed = received_count != 0 || bytes < EXT4_HUB_REQ_BYTES ||
        !fl_ext4_valid(msg->op, msg->id, msg->off, msg->len) ||
        bytes != EXT4_HUB_REQ_BYTES + (fl_ext4_input(msg->op) ? (uint32_t)msg->len : 0) ||
        !memchr(msg->req.peer.domain, 0, sizeof msg->req.peer.domain) || !msg->req.peer.ids[0];
    if (received_count)
        zx_handle_close_many(handles, received_count);
    long rc = -EINVAL;
    if (!malformed) {
        struct ext4_hub_reply *rep = malloc(sizeof *rep);
        if (!rep) {
            struct { uint32_t txid; int32_t result; } error = {msg->req.txid, -ENOMEM};
            zx_channel_write(server, 0, &error, sizeof error, NULL, 0);
            return;
        }
        if (!volume_channel)
            rc = -ENODEV;
        else {
            if (fl_ext4_input(msg->op) && msg->len)
                memcpy(rep->bytes, msg->bytes, (size_t)msg->len);
            rc = fl_volume_call(volume_channel, msg->op, msg->id, msg->off,
                                rep->bytes, (size_t)msg->len);
        }
        rep->txid = msg->req.txid;
        rep->result = (int32_t)rc;
        size_t payload = fl_ext4_size_query(msg->op, msg->bytes) ? 0 : fl_ext4_var_reply(msg->op) && rc > 0 ? (size_t)rc :
                         (!rc ? fl_ext4_fixed_reply(msg->op) : 0);
        uint32_t out_size = (uint32_t)(EXT4_HUB_REP_BYTES + payload);
        zx_channel_write(server, 0, rep, out_size, NULL, 0);
        free(rep);
        return;
    }
    // Malformed path never took volume_lock. Send header-only error reply.
    struct { uint32_t txid; int32_t result; } bad = {msg->req.txid, (int32_t)rc};
    zx_channel_write(server, 0, &bad, sizeof bad, NULL, 0);
}
