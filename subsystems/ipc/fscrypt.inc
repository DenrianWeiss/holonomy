// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/fscrypt-wire.h"
#include "storage-authority.inc"

// Separate from the TEE transport. The only destination is the private
// guest volume channel and the only operation is FL_VOLUME_CRYPT.
enum { HUB_FSCRYPT = -46 };
struct crypt_message {
    struct request req;
    struct fl_crypt_packet packet;
};
struct crypt_reply {
    unsigned txid;
    int status;
    uint8_t prefix[sizeof(struct fl_crypt_status)];
};
#define CRYPT_HEADER offsetof(struct crypt_reply, prefix)
_Static_assert(sizeof(struct fl_crypt_add) <= sizeof(((struct crypt_reply *)0)->prefix) &&
               sizeof(struct fl_crypt_remove) <= sizeof(((struct crypt_reply *)0)->prefix),
               "fscrypt output header capacity");

static int crypt_volume(zx_handle_t server, struct directory_peer *client,
                        struct crypt_message *msg) {
    const struct request *r = &msg->req;
    if (r->ticket > UINT32_MAX || !fl_crypt_command((unsigned)r->ticket))
        return -ENOTTY;
    if (r->ticket == FL_CRYPT_CLOSE)
        return -EACCES; // only PID 1 observes channel closure
    if (!volume_channel)
        return -ENODEV;
    zx_koid_t publisher;
    int rc = storage_begin(server, client, &r->peer, &publisher);
    if (rc)
        return rc;
    unsigned cmd = r->ticket;
    struct fl_crypt_packet *packet = &msg->packet;
    // Ignore padding beyond the input for non-ADD commands, including
    // the entire payload of a readiness probe.
    if (fl_app_command(cmd)) {
        memcpy(packet->bytes, &publisher, sizeof publisher);
        size_t used = cmd == FL_CRYPT_LINK ? sizeof(struct fl_app_claim) : offsetof(struct fl_app_claim, raw);
        fl_crypt_clear(packet->bytes + used, sizeof *packet - used);
    } else if (cmd != FL_FSCRYPT_ADD) {
        size_t used = fl_crypt_response_size(cmd);
        fl_crypt_clear(packet->bytes + used, sizeof *packet - used);
    }
    long result = fl_volume_call(volume_channel, FL_VOLUME_CRYPT, cmd, 0, packet, sizeof *packet);
    if (!storage_current(client, &r->peer, publisher))
        return -EACCES;
    return result > 0 || result < -4095 ? -EIO : (int)result;
}

static void reply_fscrypt(zx_handle_t server, struct directory_peer *client,
                          struct crypt_message *msg, unsigned bytes, unsigned handles) {
    struct crypt_reply reply = {.txid = msg->req.txid, .status = -EINVAL};
    size_t output = 0;
    if (bytes == sizeof *msg && !handles) {
        reply.status = crypt_volume(server, client, msg);
        if (!reply.status) {
            output = fl_crypt_response_size((unsigned)msg->req.ticket);
            memcpy(reply.prefix, msg->packet.bytes, output);
        }
    }
    // Do not reflect the request buffer. Even a successful ADD returns
    // only its fixed header, never the following input bytes.
    fl_crypt_clear(msg, sizeof *msg);
    zx_channel_write(server, 0, &reply, CRYPT_HEADER + output, NULL, 0);
    fl_crypt_clear(&reply, sizeof reply);
}

int hub_fscrypt(unsigned cmd, struct fl_crypt_packet *packet) {
    if (!packet && cmd != FL_CRYPT_READY)
        return -EINVAL;
    struct crypt_message msg = {.req = {.bind = HUB_FSCRYPT, .ticket = cmd}};
    struct crypt_reply reply = {0};
    int rc = -ENOTTY;
    if (packet) {
        if (fl_crypt_command(cmd)) {
            size_t input = (fl_app_command(cmd) || cmd == FL_FSCRYPT_ADD) ? sizeof *packet : fl_crypt_response_size(cmd);
            memcpy(msg.packet.bytes, packet->bytes, input);
        }
        fl_crypt_clear(packet, sizeof *packet);
    }
    if (!fl_crypt_command(cmd))
        goto done;
    if (!registry) {
        rc = -ENODEV;
        goto done;
    }
    struct peer_info *peer = &msg.req.peer;
    guest_ids(&peer->ids[0], &peer->ids[1], &peer->ids[2]);
    const char *domain = guest_domain();
    rc = -EACCES;
    if (!domain || strlen(domain) >= sizeof peer->domain)
        goto done;
    strcpy(peer->domain, domain);
    if (!storage_client(peer))
        goto done;

    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    unsigned bytes, handles;
    int status = zx_channel_call(registry, 0, zx_deadline_after(FL_VOLUME_TRANSACTION_NS),
                                 &call, &bytes, &handles);
    size_t output = fl_crypt_response_size(cmd);
    if (status || handles || bytes != CRYPT_HEADER + (reply.status ? 0 : output) ||
        reply.status > 0 || reply.status < -4095) {
        rc = status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
        goto done;
    }
    rc = reply.status;
    if (!rc && output)
        memcpy(packet->bytes, reply.prefix, output);
done:
    fl_crypt_clear(&msg, sizeof msg);
    fl_crypt_clear(&reply, sizeof reply);
    return rc;
}
#undef CRYPT_HEADER
