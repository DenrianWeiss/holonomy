// Cross-process regular workspace files. The hub holds one reference to the
// shared VMO per published path; importers receive a duplicate handle for the
// same VMO, so writes and VMO size changes belong to one inode across runners.
// Open file descriptions keep their own handles after unlink/replace.
#define HUB_WSFILE_PUBLISH (-76)
#define HUB_WSFILE_LOOKUP (-77)
#define HUB_WSFILE_RENAME (-78)

#define WSF_SLOTS 8192
#define WSF_BUCKETS 2048

struct wsfile_slot {
    char path[512];
    struct hub_wsfile info;
    zx_handle_t vmo;
    unsigned hash, next, links;
    zx_koid_t koid;
    struct ws_acl *access_acl;
};

static struct wsfile_slot wsf_slots[WSF_SLOTS];
static unsigned wsf_heads[WSF_BUCKETS];
static pthread_mutex_t wsfile_gate = PTHREAD_MUTEX_INITIALIZER;

struct wsfile_reply {
    unsigned txid;
    int status;
    unsigned links;
    struct hub_wsfile info;
};

static unsigned wsf_hash(const char *path) {
    unsigned h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p)
        h = (h ^ *p) * 16777619u;
    return (h ^ (h >> 16)) & (WSF_BUCKETS - 1);
}

// Only absolute, canonical storage paths without dot segments. Excludes the
// BMS restart tree, which uses its own workspace_record/VMO persistence protocol.
static int wsf_valid_path(const char *p, size_t cap) {
    if (!p || !memchr(p, 0, cap) || p[0] != '/')
        return 0;
    size_t n = strlen(p);
    if (n < 7 || p[n - 1] == '/' || strstr(p, "//") || strstr(p, "/../") ||
        strstr(p, "/./") || (n >= 3 && !strcmp(p + n - 3, "/..")) ||
        (n >= 2 && !strcmp(p + n - 2, "/.")))
        return 0;
    if (!strncmp(p, "/data/", 6) || !strncmp(p, "/mnt/", 5) ||
        !strncmp(p, "/storage/", 9) || !strncmp(p, "/log/", 5) || !strncmp(p, "/dev/shm/", 9))
        return strncmp(p, "/data/service/el1/public/bms/", sizeof "/data/service/el1/public/bms/" - 1) != 0;
    return 0;
}

static struct wsfile_slot *wsf_find_locked(const char *path, unsigned *out_bucket) {
    unsigned b = wsf_hash(path);
    if (out_bucket)
        *out_bucket = b;
    for (unsigned link = wsf_heads[b]; link; link = wsf_slots[link - 1].next) {
        struct wsfile_slot *s = &wsf_slots[link - 1];
        if (s->vmo && !strcmp(s->path, path))
            return s;
    }
    return NULL;
}

static void wsf_unlink_locked(struct wsfile_slot *s) {
    unsigned b = s->hash & (WSF_BUCKETS - 1);
    unsigned *link = &wsf_heads[b];
    unsigned idx = (unsigned)(s - wsf_slots);
    while (*link) {
        unsigned cur = *link - 1;
        if (cur == idx) {
            *link = wsf_slots[idx].next;
            wsf_slots[idx].next = 0;
            return;
        }
        link = &wsf_slots[cur].next;
    }
}

// Preserve an unlinked file's ACL through its last guest file description.
// Unnamed slots have no hash links. Reap on disconnect or allocation pressure.
static unsigned wsf_retired;
static void wsf_reap_locked(void) {
    for (unsigned i = 0; wsf_retired && i < WSF_SLOTS; ++i) {
        struct wsfile_slot *s = &wsf_slots[i];
        if (!s->vmo || s->path[0])
            continue;
        zx_info_handle_count_t count;
        if (!zx_object_get_info(s->vmo, ZX_INFO_HANDLE_COUNT, &count, sizeof count, NULL, NULL) &&
            count.handle_count == 1) {
            zx_handle_close(s->vmo);
            free(s->access_acl);
            memset(s, 0, sizeof *s);
            --wsf_retired;
        }
    }
}
// Linked names share one identity, ACL and metadata. Unlinked descriptions
// hold their own VMO handles and do not count towards st_nlink.
static void wsf_update_links_locked(struct wsfile_slot *s) {
    for (unsigned i = 0; i < WSF_SLOTS; ++i) {
        struct wsfile_slot *peer = &wsf_slots[i];
        if (peer != s && peer->vmo && peer->koid == s->koid && peer->path[0]) {
            peer->info = s->info;
            peer->links = s->links;
            peer->access_acl = s->access_acl;
        }
    }
}

static zx_handle_t wsf_retire_locked(struct wsfile_slot *s) {
    wsf_unlink_locked(s);
    if (--s->links) {
        wsf_update_links_locked(s);
        s->access_acl = NULL; // surviving aliases own the ACL
    }
    if (s->access_acl) {
        s->path[0] = 0;
        ++wsf_retired;
        return 0;
    }
    zx_handle_t old = s->vmo;
    memset(s, 0, sizeof *s);
    return old;
}
static struct wsfile_slot *wsf_free_locked(void) {
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (unsigned i = 0; i < WSF_SLOTS; ++i)
            if (!wsf_slots[i].vmo)
                return &wsf_slots[i];
        if (!wsf_retired)
            break;
        wsf_reap_locked();
    }
    return NULL;
}

static int wsf_publish_locked(const struct directory_message *m, zx_handle_t vmo, zx_koid_t koid,
                              uint64_t size, zx_handle_t *retired) {
    struct wsfile_slot *old = wsf_find_locked(m->req.path, NULL);
    if (old && m->req.ticket)
        return -EEXIST;
    unsigned mode = m->dir.mode;
    struct wsfile_slot *s = old;
    if (old && old->koid == koid) {
        *retired = old->vmo;
        ws_acl_chmod(old->access_acl, mode);
    } else {
        // Allocate before removing the old name. A failed publication must
        // leave both its content and its access policy intact.
        if (!old || old->access_acl)
            s = wsf_free_locked();
        if (!s)
            return -ENOSPC;
        struct ws_acl *acl = NULL;
        int rc = ws_acl_create(ws_acl_parent(m->req.path), &mode, &acl, NULL);
        if (rc)
            return rc;
        if (old)
            *retired = wsf_retire_locked(old);
        unsigned b = wsf_hash(m->req.path);
        strcpy(s->path, m->req.path);
        s->hash = b;
        s->next = wsf_heads[b];
        wsf_heads[b] = (unsigned)(s - wsf_slots) + 1;
        s->access_acl = acl;
        s->links = 1;
    }
    s->koid = koid;
    s->vmo = vmo;
    s->info.mode = mode;
    s->info.uid = m->dir.uid;
    s->info.gid = m->dir.gid;
    s->info.size = size;
    strcpy(s->info.label, m->dir.label);
    if (s->links > 1)
        wsf_update_links_locked(s);
    return 0;
}

enum { WSF_LINK = 3, WSF_STAT = 4 };
// Input handle ownership passes to the new name only on successful link.
static int wsf_inode_locked(const struct directory_message *m, zx_handle_t vmo,
                            zx_koid_t koid, struct wsfile_reply *reply) {
    struct wsfile_slot *src = wsf_find_locked(m->req.path, NULL);
    if (m->req.ticket == WSF_STAT) {
        if (!src || src->koid != koid) {
            src = NULL;
            for (unsigned i = 0; i < WSF_SLOTS; ++i)
                if (wsf_slots[i].vmo && wsf_slots[i].koid == koid) {
                    src = &wsf_slots[i];
                    break;
                }
        }
        if (!src)
            return -ENOENT;
    } else {
        if (!src || src->koid != koid)
            return -ENOENT;
        if (!wsf_valid_path(m->destination, sizeof m->destination))
            return -EINVAL;
        unsigned bucket;
        if (wsf_find_locked(m->destination, &bucket))
            return -EEXIST;
        struct wsfile_slot *dst = wsf_free_locked();
        if (!dst)
            return -ENOSPC;
        dst->koid = koid;
        dst->vmo = vmo;
        strcpy(dst->path, m->destination);
        dst->hash = bucket;
        dst->next = wsf_heads[bucket];
        wsf_heads[bucket] = (unsigned)(dst - wsf_slots) + 1;
        ++src->links;
        wsf_update_links_locked(src);
    }
    reply->info = src->info;
    reply->links = src->links;
    return 0;
}

static void reply_wsfile_publish(zx_handle_t server, const struct directory_message *m,
                                 zx_handle_t in_vmo) {
    struct wsfile_reply reply = {.txid = m->req.txid, .status = -EINVAL};
    uint64_t vsize = 0;
    zx_handle_t retired = 0;
    zx_info_handle_basic_t info;
    if (in_vmo && m->dir.mode >> 12 == 8 && m->dir.label[255] == 0 &&
        ((m->req.ticket == WSF_STAT && !m->req.path[0]) ||
         wsf_valid_path(m->req.path, sizeof m->req.path)) && !zx_vmo_get_size(in_vmo, &vsize) &&
        !zx_object_get_info(in_vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
        // Order: parent namespace, then shared files. ACL inheritance and
        // publication are one atomic operation w.r.t. parent default changes.
        mtx_lock(&gate);
        pthread_mutex_lock(&wsfile_gate);
        if (m->req.ticket == WSF_LINK || m->req.ticket == WSF_STAT)
            reply.status = wsf_inode_locked(m, in_vmo, info.koid, &reply);
        else if (m->req.ticket <= 1)
            reply.status = wsf_publish_locked(m, in_vmo, info.koid, vsize, &retired);
        pthread_mutex_unlock(&wsfile_gate);
        mtx_unlock(&gate);
    }
    if (retired)
        zx_handle_close(retired);
    if (in_vmo && (reply.status || m->req.ticket == WSF_STAT))
        zx_handle_close(in_vmo);
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

static void reply_wsfile_lookup(zx_handle_t server, const struct request *req) {
    struct wsfile_reply reply = {.txid = req->txid, .status = -ENOENT};
    zx_handle_t out = 0;
    if (memchr(req->path, 0, sizeof req->path) && wsf_valid_path(req->path, sizeof req->path)) {
        pthread_mutex_lock(&wsfile_gate);
        struct wsfile_slot *s = wsf_find_locked(req->path, NULL);
        if (s) {
            reply.info = s->info;
            uint64_t vsize;
            if (!zx_object_get_property(s->vmo, ZX_PROP_VMO_CONTENT_SIZE, &vsize, sizeof vsize))
                reply.info.size = vsize;
            if (!zx_handle_duplicate(s->vmo, ZX_RIGHT_SAME_RIGHTS, &out))
                reply.status = 0;
            else
                reply.status = -EIO;
        }
        pthread_mutex_unlock(&wsfile_gate);
    }
    if (reply.status && out) {
        zx_handle_close(out);
        out = 0;
    }
    zx_channel_write(server, 0, &reply, sizeof reply, out ? &out : NULL, out ? 1u : 0u);
}

static void reply_wsfile_move(zx_handle_t server, const struct directory_message *m) {
    struct wsfile_reply reply = {.txid = m->req.txid, .status = -EINVAL};
    const char *oldp = m->req.path, *newp = m->destination;
    int is_move = newp[0] != 0;
    if (!memchr(oldp, 0, sizeof m->req.path) || !memchr(newp, 0, sizeof m->destination) ||
        !wsf_valid_path(oldp, sizeof m->req.path) ||
        (is_move && !wsf_valid_path(newp, sizeof m->destination))) {
        zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
        return;
    }
    if (is_move && !strcmp(oldp, newp)) {
        reply.status = 0;
        zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
        return;
    }
    zx_handle_t dead[2] = {0};
    unsigned ndead = 0;
    pthread_mutex_lock(&wsfile_gate);
    if (is_move) {
        struct wsfile_slot *src = wsf_find_locked(oldp, NULL);
        struct wsfile_slot *victim = wsf_find_locked(newp, NULL);
        if (src && victim && src->koid == victim->koid) {
            reply.status = 0;
        } else if (m->req.ticket == 2) {
            // Both names stay indexed. Swap the complete objects in one
            // critical section, preserving duplicates held by open FDs.
            if (!src || !victim)
                reply.status = -ENOENT;
            else {
                struct hub_wsfile tmp = src->info;
                zx_handle_t handle = src->vmo;
                zx_koid_t koid = src->koid;
                unsigned links = src->links;
                src->links = victim->links;
                victim->links = links;
                struct ws_acl *acl = src->access_acl;
                src->koid = victim->koid;
                src->access_acl = victim->access_acl;
                victim->koid = koid;
                victim->access_acl = acl;
                src->info = victim->info;
                src->vmo = victim->vmo;
                victim->info = tmp;
                victim->vmo = handle;
                reply.status = 0;
            }
        } else if (src) {
            if (victim && victim != src) {
                dead[ndead++] = wsf_retire_locked(victim);
            }
            wsf_unlink_locked(src);
            strcpy(src->path, newp);
            unsigned b = wsf_hash(newp);
            src->hash = b;
            src->next = wsf_heads[b];
            wsf_heads[b] = (unsigned)(src - wsf_slots) + 1;
            reply.status = 0;
        } else {
            reply.status = -ENOENT;
        }
    } else {
        struct wsfile_slot *s = wsf_find_locked(oldp, NULL);
        if (s) {
            dead[ndead++] = wsf_retire_locked(s);
            reply.status = 0;
        } else {
            reply.status = -ENOENT;
        }
    }
    pthread_mutex_unlock(&wsfile_gate);
    for (unsigned i = 0; i < ndead; ++i)
        if (dead[i])
            zx_handle_close(dead[i]);
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_wsfile_publish(const char *path, zx_handle_t vmo, const struct hub_wsfile *info) {
    if (!registry || !vmo || !info || !wsf_valid_path(path, 512) || (info->mode >> 12) != 8)
        return -EINVAL;
    zx_handle_t send = 0;
    if (zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &send))
        return -EIO;
    struct directory_message msg;
    memset(&msg, 0, sizeof msg);
    msg.req.bind = HUB_WSFILE_PUBLISH;
    msg.req.ticket = info->create_only;
    strcpy(msg.req.path, path);
    guest_ids(&msg.req.peer.ids[0], &msg.req.peer.ids[1], &msg.req.peer.ids[2]);
    msg.dir.mode = info->mode;
    msg.dir.uid = info->uid;
    msg.dir.gid = info->gid;
    size_t ln = strlen(info->label);
    if (ln >= sizeof msg.dir.label)
        ln = sizeof msg.dir.label - 1;
    memcpy(msg.dir.label, info->label, ln);
    msg.dir.label[ln] = 0;

    struct wsfile_reply reply = {0};
    unsigned bytes = 0, count = 0;
    zx_channel_call_args_t call = {
        .wr_bytes = &msg, .wr_num_bytes = sizeof msg,
        .wr_handles = &send, .wr_num_handles = 1,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
    };
    int rc = zx_channel_call(registry, 0, zx_clock_get_monotonic() + 2000000000LL, &call, &bytes, &count);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (bytes != sizeof reply || count)
        return -EIO;
    return reply.status;
}

// Use the same authenticated VMO transfer as a publication. Stat is by
// identity and survives unlink. Link must match the original name too.
int hub_wsfile_inode(const char *path, zx_handle_t vmo, const char *dest, struct hub_wsfile *info) {
    if (!registry || !vmo || !info || (dest && (!wsf_valid_path(path, 512) ||
        !wsf_valid_path(dest, 512))))
        return -EINVAL;
    struct directory_message msg = {0};
    msg.req.bind = HUB_WSFILE_PUBLISH;
    msg.req.ticket = dest ? WSF_LINK : WSF_STAT;
    msg.dir.mode = 0100000;
    if (path && wsf_valid_path(path, 512))
        strcpy(msg.req.path, path);
    if (dest)
        strcpy(msg.destination, dest);
    struct wsfile_reply reply = {0};
    unsigned bytes = 0, count = 0;
    zx_handle_t send;
    if (zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &send))
        return -EIO;
    zx_channel_call_args_t call = {
        .wr_bytes = &msg, .wr_num_bytes = sizeof msg, .wr_handles = &send, .wr_num_handles = 1,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
    };
    if (zx_channel_call(registry, 0, ZX_TIME_INFINITE, &call, &bytes, &count) ||
        bytes != sizeof reply || count)
        return -EIO;
    if (reply.status)
        return reply.status;
    *info = reply.info;
    return (int)reply.links;
}

int hub_wsfile_read(const char *path, struct hub_wsfile *info, zx_handle_t *vmo) {
    if (vmo)
        *vmo = 0;
    if (!registry || !info || !vmo || !wsf_valid_path(path, 512))
        return -ENOENT;
    struct request req;
    memset(&req, 0, sizeof req);
    req.bind = HUB_WSFILE_LOOKUP;
    strcpy(req.path, path);
    struct wsfile_reply reply = {0};
    zx_handle_t rh[2] = {0};
    unsigned bytes = 0, count = 0;
    zx_channel_call_args_t call = {
        .wr_bytes = &req, .wr_num_bytes = sizeof req,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
        .rd_handles = rh, .rd_num_handles = 2,
    };
    int rc = zx_channel_call(registry, 0, zx_clock_get_monotonic() + 2000000000LL, &call, &bytes, &count);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (bytes != sizeof reply || reply.status > 0 || count != (reply.status ? 0u : 1u) ||
        (!reply.status && (!rh[0] || reply.info.label[sizeof reply.info.label - 1]))) {
        for (unsigned i = 0; i < count && i < 2; ++i)
            if (rh[i])
                zx_handle_close(rh[i]);
        return -EIO;
    }
    if (reply.status)
        return reply.status;
    reply.info.label[sizeof reply.info.label - 1] = 0;
    *info = reply.info;
    *vmo = rh[0];
    return 0;
}

int hub_wsfile_lookup(const char *path, struct hub_wsfile *info, zx_handle_t *vmo) {
    return !hub_wsfile_read(path, info, vmo);
}

static int wsf_move(const char *path, const char *dest, unsigned flags) {
    if (!registry || !path || (dest && !*dest))
        return -EINVAL;
    if (strlen(path) >= 512 || (dest && strlen(dest) >= 512))
        return -ENAMETOOLONG;
    struct directory_message msg;
    memset(&msg, 0, sizeof msg);
    msg.req.bind = HUB_WSFILE_RENAME;
    msg.req.ticket = flags;
    strcpy(msg.req.path, path);
    if (dest)
        strcpy(msg.destination, dest);
    struct wsfile_reply reply = {0};
    unsigned bytes = 0, count = 0;
    zx_channel_call_args_t call = {
        .wr_bytes = &msg, .wr_num_bytes = sizeof msg,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
    };
    int rc = zx_channel_call(registry, 0, zx_clock_get_monotonic() + 2000000000LL, &call, &bytes, &count);
    if (rc || bytes != sizeof reply || count)
        return -EIO;
    return reply.status;
}

int hub_wsfile_move(const char *path, const char *dest) {
    return wsf_move(path, dest, 0);
}
int hub_wsfile_exchange(const char *path, const char *dest) {
    return dest ? wsf_move(path, dest, 2) : -EINVAL;
}

#include "ws-lock-table.h"
#define HUB_WS_LOCK (-148)
static struct ws_table ws_locks;
struct ws_lock_reply { unsigned txid; int status; struct hub_range range; };
static void reply_ws_lock(zx_handle_t server, const struct request *req, zx_handle_t vmo) {
    struct ws_lock_reply reply = {.txid = req->txid, .status = -EINVAL};
    struct hub_range *q = &reply.range;
    memcpy(q, req->path, sizeof *q);
    zx_info_handle_basic_t info;
    if (q->type <= 2 && q->first <= q->last && q->last <= INT64_MAX &&
        !zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) &&
        info.type == ZX_OBJ_TYPE_VMO) {
        struct record_lock r = {(const void *)(uintptr_t)info.koid, q->first, q->last, q->type, 0};
        struct ws_owner owner = {server, req->peer.ids[0], q->description};
        pthread_mutex_lock(&wsfile_gate);
        reply.status = ws_range(&ws_locks, owner, q->query, &r);
        pthread_mutex_unlock(&wsfile_gate);
        if (q->query) {
            q->type = r.type;
            q->first = r.first;
            q->last = r.last;
            q->pid = r.owner;
        }
    }
    zx_handle_close(vmo);
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_ws_lock(zx_handle_t vmo, struct hub_range *range) {
    struct request req = {.bind = HUB_WS_LOCK};
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    memcpy(req.path, range, sizeof *range);
    zx_handle_t send;
    if (!registry || zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &send))
        return -EIO;
    struct ws_lock_reply reply;
    unsigned bytes = 0, count = 0;
    zx_channel_call_args_t call = {
        .wr_bytes = &req, .wr_num_bytes = sizeof req, .wr_handles = &send, .wr_num_handles = 1,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
    };
    // Only the immediate range operation runs on the hub. Never abandon a
    // pending acquire on timeout: it might still succeed after we return.
    if (zx_channel_call(registry, 0, ZX_TIME_INFINITE, &call, &bytes, &count) ||
        bytes != sizeof reply || count)
        return -EIO;
    *range = reply.range;
    return reply.status;
}
