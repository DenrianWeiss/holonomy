// SPDX-License-Identifier: GPL-2.0-only
// The registry serializes workspace notifications across guest supervisors.
// Ownership is the serving channel, never a PID or a guest-supplied fd.
enum { HUB_FAN = -54, HF_DIR = 0x40000000, HF_CHILD = 0x08000000, HF_ENTRY = 0x3c0 };
struct fan_request {
    struct request req;
    unsigned op, group, flags, mask;
    char dest[512];
};
struct fan_reply {
    unsigned txid;
    int status;
    struct hub_fan_record record;
};
_Static_assert(offsetof(struct hub_fan_record, name) == 52, "AArch64 DFID_NAME");
struct fan_mark {
    struct fan_mark *next;
    uint64_t id;
    unsigned mask, shared;
    char path[512];
};
struct fan_item {
    struct fan_item *next;
    struct hub_fan_record event;
    zx_handle_t permission;
};
struct fan_group {
    struct fan_group *next;
    zx_handle_t server, event;
    unsigned number, flags, count, marks;
    uint64_t bytes;
    struct fan_mark *watch;
    struct fan_fs *fs;
    struct fan_item *first, *last, *reading;
    unsigned event_mode;
    struct fan_item overflow;
};
static struct fan_group *fan_groups;
static unsigned fan_number;
static uint64_t fan_object;
#include "fanotify-fs.inc"

static void fan_publish_mask(void) {
    unsigned mask = 0;
    for (struct fan_group *q = fan_groups; q; q = q->next) {
        if (q->fs)
            mask |= q->fs->mask | 0x400;
        for (struct fan_mark *m = q->watch; m; m = m->next)
            mask |= m->mask | 0x400; // directory removal also invalidates its handle
    }
    fl_fanotify_publish(mask);
}
static void fan_flush(struct fan_group *q) {
    while (q->watch) {
        struct fan_mark *m = q->watch;
        q->watch = m->next;
        free(m);
    }
    q->marks = 0;
}
// Ownership transfers from the input queue to the access list on read.
// Only the monitoring channel can answer. Never wait under fan_gate.
static void fan_resolve(struct fan_item *it, int allow) {
    if (!it->permission)
        return;
    (void)zx_object_signal_peer(it->permission, 0, allow ? ZX_USER_SIGNAL_0 : ZX_USER_SIGNAL_1);
    zx_handle_close(it->permission);
    it->permission = 0;
}
static void fan_pop(struct fan_group *q) {
    struct fan_item *it = q->first;
    q->first = it->next;
    if (!q->first) {
        q->last = NULL;
        zx_object_signal(q->event, ZX_USER_SIGNAL_0, 0);
    }
    q->bytes -= it->event.length;
    if (it->permission) {
        it->next = q->reading;
        q->reading = it;
    } else if (it != &q->overflow)
        free(it);
    --q->count;
}
static void fan_destroy(struct fan_group **slot) {
    struct fan_group *q = *slot;
    *slot = q->next;
    fan_fs_destroy(q);
    fan_flush(q);
    while (q->first)
        fan_pop(q);
    // Linux fanotify_release allows pending permission events on last close.
    while (q->reading) {
        struct fan_item *it = q->reading;
        q->reading = it->next;
        fan_resolve(it, 1);
        free(it);
    }
    zx_handle_close(q->event);
    free(q);
}
static void fan_disconnect(zx_handle_t server) {
    mtx_lock(&fan_gate);
    int changed = 0;
    for (struct fan_group **s = &fan_groups; *s;)
        if ((*s)->server == server) {
            fan_destroy(s);
            changed = 1;
        } else
            s = &(*s)->next;
    if (changed)
        fan_publish_mask();
    mtx_unlock(&fan_gate);
}
static void fan_push(struct fan_group *q, uint64_t id, unsigned mask, int pid,
                     const char *name) {
    if (q->last == &q->overflow)
        return;
    struct fan_item *it = id && ((q->flags & 16) || q->count < 16384) ? calloc(1, sizeof *it) : NULL;
    if (!it) {
        it = &q->overflow;
        it->event = (struct hub_fan_record){.length = 24, .metadata = 24, .version = 3,
                                            .mask = 0x4000, .fd = -1};
    } else {
        struct hub_fan_record *e = &it->event;
        e->length = (52 + strlen(name) + 4) & ~3u;
        e->metadata = 24;
        e->version = 3;
        e->mask = mask;
        e->fd = -1;
        e->pid = pid;
        e->type = 2; // FAN_EVENT_INFO_TYPE_DFID_NAME
        e->info = e->length - 24;
        e->fsid[0] = 0x464c5753; // volatile guest workspace
        e->bytes = 8;
        e->format = 0x464c;
        memcpy(e->id, &id, sizeof id);
        strcpy(e->name, name);
    }
    if (q->last)
        q->last->next = it;
    else {
        q->first = it;
        zx_object_signal(q->event, 0, ZX_USER_SIGNAL_0);
    }
    q->last = it;
    q->bytes += it->event.length;
    ++q->count;
}
static int fan_apply(struct fan_group *q, const struct fan_request *r) {
    if (q->flags & 4) {
        if (r->flags & 0x110)
            return -EOPNOTSUPP;
        if (r->flags != 128 && (!(r->mask & HF_PERMS) || (r->mask & ~(HF_PERMS | HF_CHILD))))
            return -EOPNOTSUPP;
    } else if (r->mask & HF_PERMS)
        return -EOPNOTSUPP;
    if (r->flags & 256)
        return fan_fs_apply(q, r->flags, r->mask);
    if (q->fs && (r->flags & 1))
        return -EOPNOTSUPP;
    if (r->flags == 128) {
        fan_flush(q);
        return 0;
    }
    struct fan_mark **slot = &q->watch;
    while (*slot && strcmp((*slot)->path, r->req.path))
        slot = &(*slot)->next;
    if (r->flags & 2) {
        struct fan_mark *m = *slot;
        if (!m)
            return -ENOENT;
        m->mask &= ~r->mask;
        if (!(m->mask & (0xfff | HF_PERMS))) {
            *slot = m->next;
            free(m);
            --q->marks;
        }
    } else {
        if (!*slot) {
            if (!(q->flags & 32) && q->marks >= 8192)
                return -ENOSPC;
            struct fan_mark *m = calloc(1, sizeof *m);
            if (!m)
                return -ENOMEM;
            strcpy(m->path, r->req.path);
            m->shared = (q->flags & r->flags) >> 31;
            for (struct fan_group *g = fan_groups; g && !m->id; g = g->next)
                for (struct fan_mark *w = g->watch; w; w = w->next)
                    if ((q->server == g->server || (m->shared && w->shared)) && !strcmp(w->path, m->path))
                        m->id = w->id;
            if (!m->id)
                m->id = ++fan_object;
            *slot = m;
            ++q->marks;
        }
        (*slot)->mask |= r->mask;
    }
    return 0;
}
static void fan_dispatch(const struct fan_request *r) {
    const char *path = r->req.path, *slash = strrchr(path, '/');
    if (!slash)
        return;
    unsigned mask = r->mask & ~HF_DIR, dir = r->mask & HF_DIR;
    int retired = 0;
    for (struct fan_group *q = fan_groups; q; q = q->next) {
        if (q->fs) {
            if ((mask & q->fs->mask) && (!dir || (q->fs->mask & HF_DIR))) {
                int self = dir && !(mask & HF_ENTRY);
                size_t n = self ? strlen(path) : (size_t)(slash - path);
                if (n) {
                    uint64_t id = fan_dir_id(q->fs, path, n);
                    fan_push(q, id, r->mask, (int)r->req.peer.ids[0], self ? "." : slash + 1);
                }
            }
            if (dir && mask == 0x400) {
                struct fan_dir **p = fan_index(q->fs, path, strlen(path));
                if (*p)
                    fan_drop_dir(q->fs, p);
            }
            continue;
        }
        struct fan_mark **slot = &q->watch;
        while (*slot) {
            struct fan_mark *m = *slot;
            if (!m->shared && q->server != r->req.ticket) {
                slot = &m->next;
                continue;
            }
            int self = !strcmp(path, m->path);
            int child = strlen(m->path) == (size_t)(slash - path) &&
                        !memcmp(path, m->path, slash - path);
            if ((mask & m->mask) && (!dir || (m->mask & HF_DIR)) &&
                ((self && !(mask & HF_ENTRY)) ||
                 (child && !(mask & 0xc00) && (mask & HF_ENTRY || m->mask & HF_CHILD))))
                fan_push(q, m->id, r->mask, q->server == r->req.ticket || q->flags & 0x80000000u ?
                         (int)r->req.peer.ids[0] : 0, self ? "." : slash + 1);
            if (self && mask == 0x400 && (dir || (q->flags & 4))) {
                *slot = m->next;
                --q->marks;
                free(m);
                retired = 1;
            } else
                slot = &m->next;
        }
    }
    if (retired)
        fan_publish_mask();
}
// Process groups in monotonic order. The publisher waits on a private
// eventpair outside the registry and runner locks before advancing.
static int fan_permission(const struct fan_request *r, zx_handle_t *rx) {
    if (r->mask != HF_OPEN_PERM && r->mask != HF_ACCESS_PERM)
        return -EINVAL;
    const char *path = r->req.path, *slash = strrchr(path, '/');
    if (!slash)
        return -EINVAL;
    struct fan_group *chosen = NULL;
    for (struct fan_group *q = fan_groups; q; q = q->next) {
        if (!(q->flags & 4) || q->number <= r->group)
            continue;
        for (struct fan_mark *m = q->watch; m; m = m->next) {
            if (!(m->mask & r->mask))
                continue;
            if (!strcmp(m->path, path) ||
                ((m->mask & HF_CHILD) && strlen(m->path) == (size_t)(slash - path) &&
                 !memcmp(m->path, path, slash - path))) {
                chosen = q;
                break;
            }
        }
    }
    if (!chosen)
        return 0;
    if (!r->req.ticket)
        return -EOPNOTSUPP;
    if (!(chosen->flags & 16) && chosen->count >= 16384)
        return -ENOSPC;
    struct fan_item *it = calloc(1, sizeof *it);
    if (!it)
        return -ENOMEM;
    if (zx_eventpair_create(0, &it->permission, rx)) {
        free(it);
        return -ENOMEM;
    }
    it->event = (struct hub_fan_record){.length=24, .version=3, .metadata=24,
        .mask=r->mask, .fd=-1, .pid=(int)r->req.peer.ids[0], .format=chosen->event_mode};
    memcpy(it->event.id, &r->req.ticket, sizeof it->event.id);
    strcpy(it->event.name, path);
    if (chosen->last)
        chosen->last->next = it;
    else {
        chosen->first = it;
        zx_object_signal(chosen->event, 0, ZX_USER_SIGNAL_0);
    }
    chosen->last = it;
    ++chosen->count;
    chosen->bytes += 24;
    return (int)chosen->number;
}

static int fan_service(zx_handle_t server, struct fan_request *r,
                       struct hub_fan_record *out, zx_handle_t *rx) {
    if (!memchr(r->req.path, 0, sizeof r->req.path) || !memchr(r->dest, 0, sizeof r->dest))
        return -EINVAL;
    if (r->op == HF_PERMISSION)
        return fan_permission(r, rx);
    if (r->op == HF_EVENT) {
        r->req.ticket = server;
        fan_dispatch(r);
        return 0;
    }
    if (r->op == HF_MOVE) {
        size_t n = strlen(r->req.path), d = strlen(r->dest);
        for (struct fan_group *q = fan_groups; q; q = q->next) {
            if (q->fs)
                fan_move_dirs(q->fs, r->req.path, r->dest);
            for (struct fan_mark *m = q->watch; m; m = m->next)
                if ((m->shared || q->server == server) && !strncmp(m->path, r->req.path, n) && (!m->path[n] || m->path[n] == '/')) {
                    size_t tail = strlen(m->path + n) + 1;
                    if (d + tail > sizeof m->path)
                        return -ENAMETOOLONG;
                    memmove(m->path + d, m->path + n, tail);
                    memcpy(m->path, r->dest, d);
                }
        }
        return 0;
    }
    if (r->op == HF_HANDLE) {
        // Directory ids are valid while any mark on this connection pins
        // the directory. Never resolve an id from another connection.
        uint64_t id = (uint64_t)r->flags << 32 | r->mask;
        for (struct fan_group *g = fan_groups; g; g = g->next)
            if (g->server == server) {
                if (g->fs)
                    for (struct fan_dir *d = g->fs->id[id % FAN_BUCKETS]; d; d = d->id_next)
                        if (d->id == id) {
                            strcpy(out->name, d->path);
                            return 0;
                        }
                for (struct fan_mark *m = g->watch; m; m = m->next)
                    if (m->id == id) {
                        strcpy(out->name, m->path);
                        return 0;
                    }
            }
        return -ESTALE;
    }
    if (r->op == HF_OPEN) {
        if (fan_number == INT32_MAX)
            return -ENOSPC;
        struct fan_group *q = calloc(1, sizeof *q);
        if (!q)
            return -ENOMEM;
        if (zx_event_create(0, &q->event) ||
            zx_handle_duplicate(q->event, ZX_RIGHT_WAIT | ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE, rx)) {
            if (q->event)
                zx_handle_close(q->event);
            free(q);
            return -ENOMEM;
        }
        q->number = ++fan_number;
        q->server = server;
        q->flags = r->flags;
        q->event_mode = r->mask;
        q->next = fan_groups;
        fan_groups = q;
        return q->number;
    }
    struct fan_group **slot = &fan_groups;
    while (*slot && ((*slot)->server != server || (*slot)->number != r->group))
        slot = &(*slot)->next;
    struct fan_group *q = *slot;
    if (!q)
        return -EBADF;
    if (r->op == HF_CLASS)
        return q->flags & 12;
    if (r->op == HF_ANSWER) {
        if (r->flags != 1 && r->flags != 2)
            return -EINVAL;
        struct fan_item **p = &q->reading;
        while (*p && (*p)->event.fd != (int)r->mask)
            p = &(*p)->next;
        if (!*p)
            return -ENOENT;
        struct fan_item *it = *p;
        *p = it->next;
        fan_resolve(it, r->flags == 1);
        free(it);
        return 0;
    }
    if (r->op == HF_AVAILABLE)
        return q->bytes > INT32_MAX ? INT32_MAX : (int)q->bytes;
    if (r->op == HF_READ) {
        if (!q->first)
            return -EAGAIN;
        if (r->flags < q->first->event.length)
            return -EINVAL;
        if (q->first->permission) {
            if (!r->mask || r->mask > INT32_MAX)
                return -EMFILE;
            // A monitor may have closed the event descriptor before writing.
            // Never let a recycled number answer a different event.
            for (struct fan_item *it = q->reading; it; it = it->next)
                if (it->event.fd == (int)r->mask)
                    return -EBUSY;
            q->first->event.fd = r->mask;
        }
        *out = q->first->event;
        fan_pop(q);
        return 0;
    }
    int rc = 0;
    if (r->op == HF_CLOSE)
        fan_destroy(slot);
    else if (r->op == HF_MARK)
        rc = fan_apply(q, r);
    else
        return -EINVAL;
    fan_publish_mask();
    return rc;
}
