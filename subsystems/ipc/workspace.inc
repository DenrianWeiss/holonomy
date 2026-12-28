// SPDX-License-Identifier: GPL-2.0-only
// Private, per-boot BMS namespace in PID 1. The sole admitted writer and
// reader is the current foundation supervisor. No directory publication,
// guest file descriptors or file data are sent in the RPC body.
enum { HUB_WORKSPACE = -42 };
struct workspace_message {
    struct request req; // req.path is the destination for WS_MOVE and WS_EXCHANGE.
    unsigned action, cursor;
    struct workspace_record record;
};
struct workspace_reply {
    unsigned txid;
    int status;
    unsigned cursor;
    struct workspace_record record;
};
struct workspace_entry {
    struct workspace_record record;
    zx_handle_t vmo;
};

// A sorted vector of pointers keeps lookup logarithmic and restores parent
// directories before their children. WS_NEXT walks a quiescent namespace
// during startup. No server-side pointer escapes the registry gate.
static struct workspace_entry **workspace_entries;
static unsigned workspace_count, workspace_capacity;

static int workspace_path(const char *path) {
    const size_t prefix = sizeof HUB_WORKSPACE_ROOT - 1;
    if (strncmp(path, HUB_WORKSPACE_ROOT, prefix))
        return -EACCES;
    const char *part = path + prefix;
    for (;;) {
        size_t n = strcspn(part, "/");
        if (!n || (n == 1 && *part == '.') || (n == 2 && !memcmp(part, "..", 2)))
            return -EINVAL;
        if (n > 255)
            return -ENAMETOOLONG;
        if (!part[n])
            return 0;
        part += n + 1;
    }
}
static unsigned workspace_position(const char *path) {
    unsigned lo = 0, hi = workspace_count;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        if (strcmp(workspace_entries[mid]->record.path, path) < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
static struct workspace_entry *workspace_at(unsigned i, const char *path) {
    return i < workspace_count && !strcmp(workspace_entries[i]->record.path, path)
        ? workspace_entries[i] : NULL;
}
static int workspace_directory(const struct workspace_entry *e) {
    return e->record.attr.mode >> 12 == 4;
}
static int workspace_parent_check(const char *path) {
    // Parents created by init may be outside this private collection.
    char parent[sizeof workspace_entries[0]->record.path];
    strcpy(parent, path);
    for (char *p = parent + sizeof HUB_WORKSPACE_ROOT - 1; (p = strchr(p, '/')); ++p) {
        *p = 0;
        struct workspace_entry *e = workspace_at(workspace_position(parent), parent);
        if (e && !workspace_directory(e))
            return -ENOTDIR;
        *p = '/';
    }
    return 0;
}
static unsigned workspace_children(const char *path) {
    // Look up the slash explicitly: a name such as "db-journal" can sort
    // between "db" and "db/child".
    char prefix[sizeof workspace_entries[0]->record.path + 1];
    size_t n = strlen(path);
    memcpy(prefix, path, n);
    prefix[n] = '/';
    prefix[n + 1] = 0;
    unsigned i = workspace_position(prefix);
    return i < workspace_count && child_path(workspace_entries[i]->record.path, path, n)
        ? i : workspace_count;
}
static int workspace_size(zx_handle_t vmo, uint64_t *size) {
    uint64_t capacity;
    if (zx_object_get_property(vmo, ZX_PROP_VMO_CONTENT_SIZE, size, sizeof *size) ||
        zx_vmo_get_size(vmo, &capacity) || *size > capacity)
        return -EIO;
    return 0;
}
static int workspace_put(struct workspace_record *record, zx_handle_t *input) {
    unsigned type = record->attr.mode >> 12;
    if ((type != 4 && type != 8) || !memchr(record->attr.label, 0, sizeof record->attr.label) ||
        (type == 4 && record->size))
        return -EINVAL;
    for (unsigned i = 0; i < 3; ++i)
        if (record->nsec[i] >= 1000000000u)
            return -EINVAL;
    zx_info_handle_basic_t info;
    const zx_rights_t needed = ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP | ZX_RIGHT_GET_PROPERTY |
                               ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER;
    if (zx_object_get_info(*input, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO || (info.rights & needed) != needed ||
        (info.rights & ZX_RIGHT_EXECUTE))
        return -EACCES;
    int rc = workspace_size(*input, &record->size);
    if (rc || (type == 4 && record->size))
        return rc ? rc : -EINVAL;
    unsigned i = workspace_position(record->path);
    struct workspace_entry *e = workspace_at(i, record->path);
    if (e) {
        if (workspace_directory(e) != (type == 4))
            return type == 4 ? -ENOTDIR : -EISDIR;
        zx_handle_close(e->vmo);
    } else {
        rc = workspace_parent_check(record->path);
        if (rc)
            return rc;
        if (type != 4 && workspace_children(record->path) != workspace_count)
            return -EISDIR;
        if (workspace_count == workspace_capacity) {
            unsigned limit = hub_inode_limit();
            if (workspace_count >= limit)
                return -ENOSPC;
            unsigned grow = workspace_capacity ? workspace_capacity : 16;
            unsigned next = grow > limit - workspace_count ? limit : workspace_count + grow;
            void *slots = realloc(workspace_entries, (size_t)next * sizeof *workspace_entries);
            if (!slots)
                return -ENOMEM;
            workspace_entries = slots;
            workspace_capacity = next;
        }
        e = malloc(sizeof *e);
        if (!e)
            return -ENOMEM;
        memmove(workspace_entries + i + 1, workspace_entries + i,
                (workspace_count - i) * sizeof *workspace_entries);
        workspace_entries[i] = e;
        ++workspace_count;
    }
    e->record = *record;
    e->vmo = *input; // Consume the sender's duplicate, never a COW snapshot.
    *input = ZX_HANDLE_INVALID;
    return 0;
}
static void workspace_delete(unsigned i) {
    struct workspace_entry *e = workspace_entries[i];
    zx_handle_close(e->vmo);
    free(e);
    --workspace_count;
    memmove(workspace_entries + i, workspace_entries + i + 1,
            (workspace_count - i) * sizeof *workspace_entries);
    workspace_entries[workspace_count] = NULL;
    if (!workspace_count) {
        free(workspace_entries);
        workspace_entries = NULL;
        workspace_capacity = 0;
    }
}
static int workspace_compare(const void *a, const void *b) {
    return strcmp((*(struct workspace_entry *const *)a)->record.path,
                  (*(struct workspace_entry *const *)b)->record.path);
}
static int workspace_change(const char *path, const char *dest) {
    unsigned i = workspace_position(path);
    struct workspace_entry *e = workspace_at(i, path);
    if (!e)
        return -ENOENT;
    if (!dest) {
        if (workspace_directory(e) && workspace_children(path) != workspace_count)
            return -ENOTEMPTY;
        workspace_delete(i);
        return 0;
    }
    if (!strcmp(path, dest))
        return 0;
    size_t n = strlen(path), d = strlen(dest);
    if (workspace_directory(e) && child_path(dest, path, n))
        return -EINVAL;
    int rc = workspace_parent_check(dest);
    if (rc)
        return rc;
    unsigned j = workspace_position(dest);
    struct workspace_entry *victim = workspace_at(j, dest);
    if (victim && workspace_directory(victim) != workspace_directory(e))
        return workspace_directory(e) ? -ENOTDIR : -EISDIR;
    if (workspace_children(dest) != workspace_count)
        return -ENOTEMPTY;

    // Validate the entire rename before dropping a victim or modifying names.
    unsigned first = workspace_children(path), end = first;
    while (end < workspace_count && child_path(workspace_entries[end]->record.path, path, n)) {
        if (d + strlen(workspace_entries[end]->record.path + n) >= sizeof e->record.path)
            return -ENAMETOOLONG;
        ++end;
    }
    for (unsigned k = first; k < end; ++k) {
        char *name = workspace_entries[k]->record.path;
        memmove(name + d, name + n, strlen(name + n) + 1);
        memcpy(name, dest, d);
    }
    strcpy(e->record.path, dest);
    if (victim)
        workspace_delete(j);
    qsort(workspace_entries, workspace_count, sizeof *workspace_entries, workspace_compare);
    return 0;
}
static int workspace_execute(struct workspace_message *m, zx_handle_t *input,
                             struct workspace_reply *reply, zx_handle_t *out) {
    if (m->action == WS_NEXT) {
        reply->cursor = m->cursor;
        if (m->cursor >= workspace_count)
            return 0;
        const struct workspace_entry *e = workspace_entries[m->cursor];
        reply->record = e->record;
        int rc = workspace_size(e->vmo, &reply->record.size);
        if (rc || (workspace_directory(e) && reply->record.size))
            return -EIO;
        if (zx_handle_duplicate(e->vmo, ZX_RIGHT_SAME_RIGHTS, out))
            return -EMFILE;
        ++reply->cursor;
        return 0;
    }
    if (!memchr(m->record.path, 0, sizeof m->record.path) || !memchr(m->req.path, 0, sizeof m->req.path))
        return -ENAMETOOLONG;
    int rc = workspace_path(m->record.path);
    if (rc)
        return rc;
    if (m->action == WS_PUT)
        return workspace_put(&m->record, input);
    if (m->action == WS_REMOVE)
        return workspace_change(m->record.path, NULL);
    if (m->action == WS_EXCHANGE) {
        if ((rc = workspace_path(m->req.path)))
            return rc;
        unsigned a = workspace_position(m->record.path), b = workspace_position(m->req.path);
        struct workspace_entry *x = workspace_at(a, m->record.path), *y = workspace_at(b, m->req.path);
        if (!x || !y)
            return -ENOENT;
        if (workspace_directory(x) || workspace_directory(y))
            return -EOPNOTSUPP;
        strcpy(x->record.path, m->req.path);
        strcpy(y->record.path, m->record.path);
        workspace_entries[a] = y;
        workspace_entries[b] = x;
        return 0;
    }
    if (m->action != WS_MOVE)
        return -EINVAL;
    rc = workspace_path(m->req.path);
    return rc ? rc : workspace_change(m->record.path, m->req.path);
}
static void reply_workspace(zx_handle_t server, struct directory_peer *client,
                            struct workspace_message *m, zx_handle_t *handles, unsigned count) {
    struct workspace_reply reply = {.txid = m->req.txid, .status = -EINVAL};
    zx_handle_t out = 0;
    zx_info_handle_basic_t info;
    if (count == (m->action == WS_PUT) && m->action <= WS_EXCHANGE &&
        !zx_object_get_info(server, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
        mtx_lock(&gate);
        reply.status = workspace_acquire(client, &m->req.peer, info.koid);
        if (!reply.status)
            reply.status = workspace_execute(m, handles, &reply, &out);
        mtx_unlock(&gate);
    }
    if (count && handles[0])
        zx_handle_close_many(handles, count);
    zx_channel_write(server, 0, &reply, sizeof reply, &out, !!out);
}

int hub_workspace(enum workspace_action action, struct workspace_record *record, const char *dest,
                  zx_handle_t *vmo, unsigned *cursor) {
    if (!registry)
        return -ENODEV;
    if (!record || (unsigned)action > WS_EXCHANGE || (action == WS_MOVE || action == WS_EXCHANGE) != !!dest ||
        (action == WS_NEXT && (!vmo || !cursor)) || (action == WS_PUT && (!vmo || !*vmo)))
        return -EINVAL;
    struct workspace_message msg = {.req.bind = HUB_WORKSPACE, .action = action};
    struct peer_info *peer = &msg.req.peer;
    guest_ids(&peer->ids[0], &peer->ids[1], &peer->ids[2]);
    snprintf(peer->domain, sizeof peer->domain, "%s", guest_domain());
    if (!workspace_image(peer, exe_path))
        return -EACCES;
    if (action == WS_NEXT)
        msg.cursor = *cursor;
    else {
        if (!memchr(record->path, 0, sizeof record->path) || (dest && strlen(dest) >= sizeof msg.req.path))
            return -ENAMETOOLONG;
        if (action == WS_PUT)
            msg.record = *record;
        else
            strcpy(msg.record.path, record->path);
        if (dest)
            strcpy(msg.req.path, dest);
    }
    zx_handle_t send = 0, received = 0;
    if (action == WS_PUT && zx_handle_duplicate(*vmo, ZX_RIGHT_SAME_RIGHTS, &send))
        return -EBADF;
    struct workspace_reply reply;
    uint32_t bytes = 0, count = 0;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
        .wr_handles = &send, .wr_num_handles = !!send, .rd_bytes = &reply,
        .rd_num_bytes = sizeof reply, .rd_handles = &received, .rd_num_handles = 1};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(2000000000LL), &call, &bytes, &count);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (bytes == sizeof reply) {
        if (reply.status || action != WS_NEXT) {
            if (!count)
                return reply.status;
        } else if (reply.cursor == *cursor + count && count == !!received) {
            *vmo = received;
            *record = reply.record;
            *cursor = reply.cursor;
            return 0;
        }
    }
    if (received)
        zx_handle_close(received);
    return -EIO;
}
