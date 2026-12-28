// SPDX-License-Identifier: GPL-2.0-only
#include "../tee-sim/store-wire.h"
// Object frames are variable length and can exactly match a workspace RPC.
// Never share dispatch IDs with workspace or watcher traffic.
enum { HUB_TEE_STORE = -58, HUB_TEE_OBJECT = -59 };
struct store_message { struct request req; uint32_t id[3]; };
struct store_reply { unsigned txid; int rc; uint8_t key[64]; };
struct store_object_message { struct request req; struct fl_store_object_packet object; };
struct store_object_reply {
    unsigned txid;
    int rc;
    struct fl_store_object_reply object;
};
#ifdef FL_CHILD
#include "storage-authority.inc"
static int service_identity(const struct peer_info *peer, uint32_t domain) {
    if (!peer || peer->ids[0] <= 1 || peer->ids[0] >= FL_PID_LIMIT || peer->domain[127])
        return 0;
    if (domain == FL_STORE_DOMAIN_HUKS)
        return peer->ids[1] == 3510 && !strcmp(peer->domain, "u:r:huks_service:s0");
    if (domain == FL_STORE_DOMAIN_ACCOUNT)
        return peer->ids[1] == 3058 && !strcmp(peer->domain, "u:r:accountmgr:s0");
    if (domain == FL_STORE_DOMAIN_COMPANION)
        return peer->ids[1] == 6668 && !strcmp(peer->domain, "u:r:cadaemon:s0");
    return 0;
}
static int service_client(const struct peer_info *peer, uint32_t domain) {
    return service_identity(peer, domain) && guest_real_uid() == peer->ids[1] &&
           directory_image(peer, exe_path);
}
static int service_begin(zx_handle_t server, struct directory_peer *client,
                         const struct peer_info *peer, uint32_t domain, zx_koid_t *publisher) {
    if (!service_identity(peer, domain))
        return -EACCES;
    unsigned role = directory_role(peer);
    zx_info_handle_basic_t info;
    if (zx_object_get_info(server, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -EIO;
    *publisher = info.koid;
    int rc = publisher_check(client, peer, *publisher, role);
    if (!rc && !client->role)
        publisher_bind(client, role, *publisher);
    return rc;
}
static int service_current(const struct directory_peer *client, const struct peer_info *peer,
                           uint32_t domain, zx_koid_t publisher) {
    unsigned role = directory_role(peer);
    if (!service_identity(peer, domain))
        return 0;
    mtx_lock(&gate);
    int current = client->role == role &&
                  !publisher_check(client, peer, publisher, role);
    mtx_unlock(&gate);
    return current;
}
#endif
static int store_allowed(const struct request *r) {
    return r->peer.ids[0] > 1 && r->peer.ids[0] < FL_PID_LIMIT && !r->peer.ids[1] &&
           !r->peer.ids[2] && !r->peer.domain[127] &&
           !strcmp(r->peer.domain, "u:r:storage_daemon:s0") &&
           (r->ticket == FL_STORE_CREATE || r->ticket == FL_STORE_LOCK);
}
static void reply_store(zx_handle_t server, struct directory_peer *client,
                        const struct store_message *msg) {
    const struct request *r = &msg->req;
    struct store_reply rep = {.txid = r->txid, .rc = -EACCES};
    if (volume_channel && store_allowed(r)) {
#ifdef FL_CHILD
        zx_koid_t publisher;
        rep.rc = storage_begin(server, client, &r->peer, &publisher);
        if (!rep.rc) {
#ifdef FL_IZIRCONEE
            rep.rc = r->ticket == FL_STORE_CREATE ? iz_fbex_create(msg->id, rep.key) :
                                                    iz_fbex_lock(msg->id[1]);
#else
            memcpy(rep.key, msg->id, sizeof msg->id);
            rep.rc = fl_volume_call(volume_channel, FL_VOLUME_TEE, r->ticket, 0,
                                    rep.key, sizeof rep.key);
#endif
            if (!storage_current(client, &r->peer, publisher))
                rep.rc = -EACCES;
            if (rep.rc || r->ticket != FL_STORE_CREATE)
                fl_store_clear(rep.key, sizeof rep.key);
        }
#else
        (void)client;
#ifdef FL_EXT4_PROBE
        // Standalone probes have no supervised child or lease. Preserve
        // their absent-provider result without forwarding to any store.
        rep.rc = -ENOSYS;
#endif
#endif
    }
    zx_channel_write(server, 0, &rep, sizeof rep, NULL, 0);
    fl_store_clear(&rep, sizeof rep);
}

int hub_tee_store(unsigned action, const uint32_t id[3], uint8_t key[64]) {
    if (!registry || !id || (action == FL_STORE_CREATE && !key))
        return -EINVAL;
    struct store_message msg = {.req = {.bind = HUB_TEE_STORE, .ticket = action}};
    struct peer_info *peer = &msg.req.peer;
    guest_ids(&peer->ids[0], &peer->ids[1], &peer->ids[2]);
    if (!guest_domain() || strlen(guest_domain()) >= sizeof peer->domain)
        return -EACCES;
    strcpy(peer->domain, guest_domain());
    if (!store_allowed(&msg.req))
        return -EACCES;
#ifdef FL_CHILD
    // Match the current executable on every call, including inherited FDs.
    if (!storage_client(peer))
        return -EACCES;
#endif
    memcpy(msg.id, id, sizeof msg.id);
    struct store_reply reply = {0};
    unsigned bytes, count;
    zx_channel_call_args_t args = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(8000000000LL), &args, &bytes, &count);
    rc = rc || bytes != sizeof reply || count ? -EIO : reply.rc;
    if (!rc && action == FL_STORE_CREATE)
        memcpy(key, reply.key, sizeof reply.key);
    fl_store_clear(&reply, sizeof reply);
    return rc;
}

static void reply_store_object(zx_handle_t server, struct directory_peer *client,
                               struct store_object_message *msg, size_t bytes) {
    const struct request *r = &msg->req;
    struct fl_store_object_packet *packet = &msg->object;
    const uint32_t request_domain = packet->domain;
    struct store_object_reply rep = {.txid = r->txid, .rc = -EACCES};
    size_t prefix = sizeof(struct request) + FL_STORE_OBJECT_REQUEST_SIZE;
    if (volume_channel && r->ticket >= FL_STORE_OBJECT_CREATE && r->ticket <= FL_STORE_OBJECT_REPLACE &&
        request_domain != FL_STORE_DOMAIN_DEVICE && packet->peer_pid == r->peer.ids[0] &&
        packet->chunk_size <= FL_STORE_OBJECT_CHUNK && bytes == prefix + packet->chunk_size) {
#ifdef FL_CHILD
        zx_koid_t publisher;
        uint32_t domain = packet->domain;
        rep.rc = service_begin(server, client, &r->peer, domain, &publisher);
        if (!rep.rc) {
            rep.rc = fl_volume_call(volume_channel, FL_VOLUME_TEE, r->ticket, 0,
                                    packet, FL_STORE_OBJECT_REQUEST_SIZE + packet->chunk_size);
            // On transport failure packet may still hold the request. Only
            // the short-buffer status carries metadata on an error.
            if (!rep.rc || rep.rc == -ENOSPC)
                memcpy(&rep.object, packet, sizeof rep.object);
            if (!service_current(client, &r->peer, domain, publisher)) {
                rep.rc = -EACCES;
                fl_store_clear(&rep.object, sizeof rep.object);
            }
        }
#else
        (void)client;
#endif
    }
#ifdef __Fuchsia__
    if (rep.rc && (request_domain == FL_STORE_DOMAIN_ACCOUNT ||
                   request_domain == FL_STORE_DOMAIN_COMPANION)) {
        static _Thread_local unsigned samples;
        if (samples < 4) {
            ++samples;
            char line[80];
            int n = snprintf(line, sizeof line, "FL_STORE stage=registry rc=%d\n", rep.rc);
            if (n > 0 && (size_t)n < sizeof line)
                zx_debug_write(line, (size_t)n);
        }
    }
#endif
    zx_channel_write(server, 0, &rep, sizeof rep, NULL, 0);
    fl_store_clear(packet, sizeof *packet);
    fl_store_clear(&rep, sizeof rep);
}

#ifdef FL_CHILD
static int store_object_call(struct store_object_message *msg, struct store_object_reply *rep) {
    memset(rep, 0, sizeof *rep);
    unsigned bytes, count;
    zx_channel_call_args_t args = {
        .wr_bytes = msg, .wr_num_bytes = sizeof(struct request) + FL_STORE_OBJECT_REQUEST_SIZE + msg->object.chunk_size,
        .rd_bytes = rep, .rd_num_bytes = sizeof *rep,
    };
    int rc = zx_channel_call(registry, 0, zx_deadline_after(30000000000LL), &args, &bytes, &count);
    if (rc || bytes != sizeof *rep || count)
        return -EIO;
    const struct fl_store_object_reply *object = &rep->object;
    if (rep->rc == -ENOSPC && msg->req.ticket == FL_STORE_OBJECT_LOAD) {
        if (object->required <= msg->object.capacity ||
            object->required > FL_STORE_MAX_OBJECT_DATA || object->chunk_size)
            return -EIO;
    } else if (!rep->rc && msg->req.ticket == FL_STORE_OBJECT_LOAD) {
        if (object->required > msg->object.capacity || msg->object.offset > object->required ||
            object->chunk_size > FL_STORE_OBJECT_CHUNK ||
            object->chunk_size > object->required - msg->object.offset ||
            (!object->chunk_size && object->required != msg->object.offset))
            return -EIO;
    } else if (object->required || object->chunk_size || rep->rc > 0) {
        return -EIO;
    }
    return rep->rc;
}
#endif

int hub_tee_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                   void *data, size_t *data_size) {
    if (!registry || !id || !id_size || id_size > FL_STORE_MAX_OBJECT_ID || !data_size ||
        domain < FL_STORE_DOMAIN_HUKS || domain > FL_STORE_DOMAIN_COMPANION ||
        action < FL_STORE_OBJECT_CREATE || action > FL_STORE_OBJECT_REPLACE ||
        *data_size > FL_STORE_MAX_OBJECT_DATA)
        return -EINVAL;
    size_t capacity = action == FL_STORE_OBJECT_LOAD ? *data_size : 0;
    size_t input_size = action == FL_STORE_OBJECT_LOAD || action == FL_STORE_OBJECT_DESTROY ? id_size :
                        id_size + *data_size;
    if ((capacity && !data) || (action != FL_STORE_OBJECT_LOAD && action != FL_STORE_OBJECT_DESTROY &&
                                *data_size && !data) ||
        (action == FL_STORE_OBJECT_DESTROY && *data_size) || input_size < id_size)
        return -EINVAL;
#ifndef FL_CHILD
    return -ENOSYS;
#else
    static uint64_t serial;
    if (!++serial)
        ++serial;
    struct store_object_message msg = {
        .req = {.bind = HUB_TEE_OBJECT, .ticket = action},
        .object = {
            .transaction = serial, .domain = domain, .id_size = id_size,
            .input_size = input_size, .capacity = capacity,
        },
    };
    struct peer_info *peer = &msg.req.peer;
    guest_ids(&peer->ids[0], &peer->ids[1], &peer->ids[2]);
    msg.object.peer_pid = peer->ids[0];
    if (!guest_domain() || strlen(guest_domain()) >= sizeof peer->domain)
        return -EACCES;
    strcpy(peer->domain, guest_domain());
    if (!service_client(peer, domain))
        return -EACCES;
    struct store_object_reply rep;
    int rc = 0;
    if (action == FL_STORE_OBJECT_LOAD) {
        memcpy(msg.object.bytes, id, id_size);
        msg.object.chunk_size = id_size;
        size_t received = 0, required = 0;
        for (;;) {
            rc = store_object_call(&msg, &rep);
            if (rc) {
                if (rc == -ENOSPC)
                    *data_size = rep.object.required;
                break;
            }
            if (!received) {
                required = rep.object.required;
                if (required > capacity) {
                    rc = -EIO;
                    break;
                }
            }
            if (rep.object.required != required || rep.object.chunk_size > required - received) {
                rc = -EIO;
                break;
            }
            if (rep.object.chunk_size)
                memcpy((uint8_t *)data + received, rep.object.bytes, rep.object.chunk_size);
            received += rep.object.chunk_size;
            if (received == required) {
                *data_size = required;
                break;
            }
            msg.object.offset = received;
            msg.object.chunk_size = 0;
        }
        if (rc && rc != -ENOSPC)
            *data_size = 0;
        if (rc && data && capacity)
            fl_store_clear(data, capacity);
    } else {
        size_t offset = 0;
        while (offset < input_size) {
            size_t chunk = input_size - offset;
            if (chunk > FL_STORE_OBJECT_CHUNK)
                chunk = FL_STORE_OBJECT_CHUNK;
            for (size_t i = 0; i < chunk; ++i) {
                size_t at = offset + i;
                msg.object.bytes[i] = at < id_size ? ((const uint8_t *)id)[at] :
                                      ((const uint8_t *)data)[at - id_size];
            }
            msg.object.offset = offset;
            msg.object.chunk_size = chunk;
            rc = store_object_call(&msg, &rep);
            if (rc || rep.object.chunk_size || rep.object.required)
                break;
            offset += chunk;
        }
        if (!rc && offset == input_size)
            *data_size = action == FL_STORE_OBJECT_DESTROY ? 0 : input_size - id_size;
    }
    fl_store_clear(&msg, sizeof msg);
    fl_store_clear(&rep, sizeof rep);
    return rc;
#endif
}
