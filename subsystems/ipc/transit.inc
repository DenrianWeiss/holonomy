// SPDX-License-Identifier: GPL-2.0-only
// A datagram cannot carry handles. Escrow one sealed channel per parcel and
// authorize claim/cancellation with kernel socket identities, never a PID.
enum { STAGE = 5, CLAIM, CANCEL, STAGE_EPOLL = 8, TRANSIT_BUCKETS = 256 };
enum { HUB_WATCH_PUBLISH = -40, HUB_WATCH_CLAIM = -41, HUB_WATCH_REMOVE = -42,
       HUB_WATCH_DROP = -43 };
static void shared_watch_drop_koid(zx_koid_t object);
struct transit {
    uint64_t ticket, generation;
    zx_handle_t endpoint, channel, object;
    zx_koid_t sender, receiver, epoll;
    struct transit *next;
};
struct transit_response { unsigned txid; int status; };
static struct transit *pending[TRANSIT_BUCKETS];
static mtx_t transit_gate;
static zx_handle_t transit_port;
static uint64_t transit_generation;

static struct transit **transit_by_ticket(uint64_t ticket) {
    struct transit **slot = &pending[ticket % TRANSIT_BUCKETS];
    while (*slot && (*slot)->ticket != ticket)
        slot = &(*slot)->next;
    return slot;
}
static void transit_drop(struct transit **slot) {
    struct transit *t = *slot;
    *slot = t->next;
    zx_handle_close(t->endpoint);
    if (t->channel)
        zx_handle_close(t->channel);
    if (t->epoll) {
        zx_info_handle_count_t info;
        if (t->object && !zx_object_get_info(t->object, ZX_INFO_HANDLE_COUNT, &info, sizeof info, NULL, NULL) &&
            info.handle_count == 1)
            shared_watch_drop_koid(t->epoll);
    }
    if (t->object)
        zx_handle_close(t->object);
    free(t);
}
static int transit_events(void *unused) {
    (void)unused;
    zx_port_packet_t packet;
    while (!zx_port_wait(transit_port, ZX_TIME_INFINITE, &packet)) {
        if (packet.status || !(packet.signal.observed & ZX_SOCKET_PEER_CLOSED))
            continue;
        // Low bits identify the bucket. Stale notifications cannot remove
        // entries created later with a colliding ticket.
        mtx_lock(&transit_gate);
        struct transit **link = &pending[packet.key % TRANSIT_BUCKETS];
        while (*link && (*link)->generation != packet.key)
            link = &(*link)->next;
        if (*link)
            transit_drop(link);
        mtx_unlock(&transit_gate);
    }
    mtx_lock(&transit_gate);
    for (unsigned i = 0; i < TRANSIT_BUCKETS; ++i)
        while (pending[i])
            transit_drop(&pending[i]);
    zx_handle_close(transit_port);
    transit_port = 0;
    mtx_unlock(&transit_gate);
    return 0;
}
static int transfer(struct request *req, zx_handle_t handles[3], unsigned count,
                    zx_handle_t *channel) {
    zx_info_handle_basic_t info;
    if (req->bind < STAGE || req->bind > STAGE_EPOLL ||
        (req->bind > CANCEL && req->bind != STAGE_EPOLL) ||
        count != (req->bind == STAGE ? 2u : req->bind == STAGE_EPOLL ? 3u : 1u) || !req->ticket ||
        zx_object_get_info(handles[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_SOCKET)
        return -EINVAL;
    struct transit **slot = transit_by_ticket(req->ticket);
    if (req->bind != STAGE && req->bind != STAGE_EPOLL) {
        if (!*slot)
            return -ENOENT;
        if (req->bind == CLAIM && (*slot)->receiver == info.koid) {
            *channel = (*slot)->channel;
            (*slot)->channel = 0;
            (*slot)->epoll = 0;
        } else if (req->bind != CANCEL || (*slot)->sender != info.koid)
            return -EACCES;
        transit_drop(slot);
        return 0;
    }
    if (*slot)
        return -EEXIST;
    if (zx_object_wait_one(handles[0], ZX_SOCKET_PEER_CLOSED, 0, NULL) != ZX_ERR_TIMED_OUT)
        return -EPIPE;
    if (!transit_port) {
        int rc = zx_port_create(0, &transit_port);
        if (rc)
            return reply_errno(rc);
        thrd_t worker;
        if (thrd_create(&worker, transit_events, NULL) != thrd_success) {
            zx_handle_close(transit_port);
            transit_port = 0;
            return -EAGAIN;
        }
        thrd_detach(worker);
    }
    struct transit *t = malloc(sizeof *t);
    if (!t)
        return -ENOMEM;
    uint64_t key = ++transit_generation * TRANSIT_BUCKETS + req->ticket % TRANSIT_BUCKETS;
    int rc = zx_object_wait_async(handles[0], transit_port, key, ZX_SOCKET_PEER_CLOSED, 0);
    if (rc) {
        free(t);
        return reply_errno(rc);
    }
    *t = (struct transit){.ticket = req->ticket, .generation = key, .endpoint = handles[0],
                          .channel = handles[1], .sender = info.koid, .receiver = info.related_koid};
    *slot = t;
    if (req->bind == STAGE_EPOLL) {
        zx_info_handle_basic_t object;
        if (zx_object_get_info(handles[2], ZX_INFO_HANDLE_BASIC, &object, sizeof object, NULL, NULL) ||
            object.type != ZX_OBJ_TYPE_VMO) {
            transit_drop(slot);
            return -EINVAL;
        }
        t->epoll = object.koid;
        if (zx_handle_duplicate(handles[2], ZX_RIGHT_SAME_RIGHTS, &t->object)) {
            transit_drop(slot);
            return -ENOMEM;
        }
    }
    handles[0] = handles[1] = 0;
    return 0;
}

static int transit_call(int op, zx_handle_t endpoint, zx_handle_t channel, uint64_t ticket,
                        zx_handle_t *claimed, zx_handle_t object) {
    zx_handle_t pair[3] = {0, channel, 0}, result = 0;
    if (!registry || !ticket || zx_handle_duplicate(endpoint, ZX_RIGHT_INSPECT | ZX_RIGHT_WAIT |
                                                   ZX_RIGHT_TRANSFER, &pair[0]) ||
        (object && zx_handle_duplicate(object, ZX_RIGHT_SAME_RIGHTS, &pair[2]))) {
        if (channel)
            zx_handle_close(channel);
        if (pair[0])
            zx_handle_close(pair[0]);
        return -EBADF;
    }
    struct request req = {.bind = op, .ticket = ticket};
    struct transit_response response = {0};
    uint32_t bytes, n;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .wr_handles = pair, .wr_num_handles = channel ? 2u + !!object : 1u,
                                   .rd_bytes = &response, .rd_num_bytes = sizeof response,
                                   .rd_handles = &result, .rd_num_handles = 1};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(2000000000), &call, &bytes, &n);
    if (rc)
        return reply_errno(rc);
    if (bytes != sizeof response || response.status > 0 || n != (op == CLAIM && !response.status)) {
        if (n)
            zx_handle_close(result);
        return -EIO;
    }
    if (claimed)
        *claimed = result;
    return response.status;
}
int hub_stage_checked(zx_handle_t destination, zx_handle_t channel, uint64_t *ticket) {
    do {
        zx_cprng_draw(ticket, sizeof *ticket);
    } while (!*ticket);
    int rc = transit_call(STAGE, destination, channel, *ticket, NULL, 0);
    if (rc == -ETIMEDOUT)
        transit_call(CANCEL, destination, 0, *ticket, NULL, 0);
    if (rc)
        *ticket = 0;
    return rc;
}
uint64_t hub_stage(zx_handle_t destination, zx_handle_t channel) {
    uint64_t ticket;
    return hub_stage_checked(destination, channel, &ticket) ? 0 : ticket;
}
zx_handle_t hub_claim(zx_handle_t receiver, uint64_t ticket) {
    zx_handle_t result = 0;
    transit_call(CLAIM, receiver, 0, ticket, &result, 0);
    return result;
}
void hub_cancel(zx_handle_t destination, uint64_t ticket) {
    transit_call(CANCEL, destination, 0, ticket, NULL, 0);
}
int hub_stage_epoll(zx_handle_t destination, zx_handle_t channel, zx_handle_t object, uint64_t *ticket) {
    do {
        zx_cprng_draw(ticket, sizeof *ticket);
    } while (!*ticket);
    int rc = transit_call(STAGE_EPOLL, destination, channel, *ticket, NULL, object);
    if (rc == -ETIMEDOUT)
        transit_call(CANCEL, destination, 0, *ticket, NULL, 0);
    if (rc)
        *ticket = 0;
    return rc;
}

struct shared_watch {
    zx_koid_t object;
    uint64_t id;
    zx_handle_t source;
    struct shared_watch *next;
};
static struct shared_watch *shared_watches;
static void shared_watch_drop_koid(zx_koid_t object) {
    struct shared_watch **slot = &shared_watches;
    while (*slot) {
        struct shared_watch *old = *slot;
        if (old->object != object) {
            slot = &old->next;
            continue;
        }
        *slot = old->next;
        zx_handle_close(old->source);
        free(old);
    }
}

// One hub-held VMO handle per tracked epoll. While any process (or an in-flight
// channel message) holds another VMO handle, handle_count exceeds 1 on this
// reference, so hub never drops shared watches still visible to a peer.
struct shared_epoll_track {
    zx_koid_t object;
    zx_handle_t vmo;
    struct shared_epoll_track *next;
};
static struct shared_epoll_track *shared_epoll_tracks;

static void shared_epoll_track_add(zx_koid_t object, zx_handle_t vmo) {
    for (struct shared_epoll_track *t = shared_epoll_tracks; t; t = t->next)
        if (t->object == object)
            return;
    struct shared_epoll_track *t = calloc(1, sizeof *t);
    if (!t || zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &t->vmo)) {
        free(t);
        return;
    }
    t->object = object;
    t->next = shared_epoll_tracks;
    shared_epoll_tracks = t;
}

static void shared_epoll_gc(void) {
    struct shared_epoll_track **link = &shared_epoll_tracks;
    while (*link) {
        struct shared_epoll_track *t = *link;
        zx_info_handle_count_t count;
        if (!zx_object_get_info(t->vmo, ZX_INFO_HANDLE_COUNT, &count, sizeof count, NULL, NULL) &&
            count.handle_count > 1) {
            link = &t->next;
            continue;
        }
        *link = t->next;
        shared_watch_drop_koid(t->object);
        zx_handle_close(t->vmo);
        free(t);
    }
}

static int watch_transfer(struct request *req, zx_handle_t handles[2], unsigned count,
                          zx_handle_t *result) {
    if (result)
        *result = 0;
    zx_info_handle_basic_t info;
    if (!result || req->bind < HUB_WATCH_DROP || req->bind > HUB_WATCH_PUBLISH ||
        count != (req->bind == HUB_WATCH_PUBLISH ? 2u : 1u) ||
        (req->bind != HUB_WATCH_DROP && (!req->ticket || !(req->ticket >> 32))) ||
        zx_object_get_info(handles[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO)
        return -22;
    shared_epoll_gc();
    struct shared_watch **slot = &shared_watches;
    if (req->bind != HUB_WATCH_DROP)
        while (*slot && ((*slot)->object != info.koid || (*slot)->id != req->ticket))
            slot = &(*slot)->next;
    if (req->bind == HUB_WATCH_DROP) {
        // Unticketed drop only garbage-collects epolls with no remaining
        // handles outside this hub; ticketed drop removes one exact entry.
        if (req->ticket)
            while (*slot && ((*slot)->object != info.koid || (*slot)->id != req->ticket))
                slot = &(*slot)->next;
        if (req->ticket && *slot) {
            struct shared_watch *old = *slot;
            *slot = old->next;
            zx_handle_close(old->source);
            free(old);
        }
        return 0;
    }
    if (req->bind == HUB_WATCH_REMOVE) {
        if (!*slot)
            return 0;
        struct shared_watch *old = *slot;
        *slot = old->next;
        zx_handle_close(old->source);
        free(old);
        return 0;
    }
    if (req->bind == HUB_WATCH_CLAIM) {
        shared_epoll_track_add(info.koid, handles[0]);
        if (!*slot)
            return -2;
        return zx_handle_duplicate((*slot)->source, ZX_RIGHT_SAME_RIGHTS, result) ? -12 : 0;
    }
    zx_info_handle_basic_t source;
    if (zx_object_get_info(handles[1], ZX_INFO_HANDLE_BASIC, &source, sizeof source, NULL, NULL) ||
        (source.type != ZX_OBJ_TYPE_EVENT && source.type != ZX_OBJ_TYPE_SOCKET &&
         source.type != ZX_OBJ_TYPE_TIMER && source.type != ZX_OBJ_TYPE_PROCESS &&
         source.type != ZX_OBJ_TYPE_CHANNEL))
        return -22;
    zx_handle_t copy = 0;
    if (zx_handle_duplicate(handles[1], ZX_RIGHT_SAME_RIGHTS, &copy))
        return -12;
    shared_epoll_track_add(info.koid, handles[0]);
    if (*slot) {
        zx_handle_close((*slot)->source);
        (*slot)->source = copy;
        return 0;
    }
    struct shared_watch *w = malloc(sizeof *w);
    if (!w) {
        zx_handle_close(copy);
        return -12;
    }
    *w = (struct shared_watch){info.koid, req->ticket, copy, shared_watches};
    shared_watches = w;
    return 0;
}

static int watch_call(int op, zx_handle_t object, uint64_t id, zx_handle_t source,
                      zx_handle_t *claimed) {
    struct watch_reply reply = {0};
    zx_handle_t input[2] = {0}, output[2] = {0};
    if (!registry)
        return -95;
    if (zx_handle_duplicate(object, ZX_RIGHT_SAME_RIGHTS, &input[0]))
        return -12;
    if (source && zx_handle_duplicate(source, ZX_RIGHT_SAME_RIGHTS, &input[1])) {
        zx_handle_close(input[0]);
        return -95;
    }
    struct request req = {.bind = op, .ticket = id};
    uint32_t bytes, count;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .wr_handles = input, .wr_num_handles = source ? 2u : 1u,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
                                   .rd_handles = output, .rd_num_handles = 2};
    if (zx_channel_call(registry, 0, zx_deadline_after(2000000000), &call, &bytes, &count))
        return -5;
    unsigned expected = (op == HUB_WATCH_PUBLISH || (op == HUB_WATCH_CLAIM && !reply.status)) ? 2u : 1u;
    if (bytes != sizeof reply || reply.status > 0 || count != expected) {
        zx_handle_close_many(output, count);
        return -5;
    }
    if (op == HUB_WATCH_CLAIM && !reply.status) {
        if (!claimed) {
            zx_handle_close_many(output, count);
            return -22;
        }
        *claimed = output[1];
        output[1] = 0;
    }
    zx_handle_close_many(output, count);
    return reply.status;
}
int hub_watch_publish(zx_handle_t object, unsigned slot, unsigned generation, zx_handle_t source) {
    return watch_call(HUB_WATCH_PUBLISH, object, (uint64_t)generation << 32 | slot, source, NULL);
}
int hub_watch_claim(zx_handle_t object, unsigned slot, unsigned generation, zx_handle_t *source) {
    *source = 0;
    return watch_call(HUB_WATCH_CLAIM, object, (uint64_t)generation << 32 | slot, 0, source);
}
int hub_watch_remove(zx_handle_t object, unsigned slot, unsigned generation) {
    return watch_call(HUB_WATCH_REMOVE, object, (uint64_t)generation << 32 | slot, 0, NULL);
}
int hub_watch_drop(zx_handle_t object) {
    return watch_call(HUB_WATCH_DROP, object, 0, 0, NULL);
}
