#include "storage-mount-path.h"
// PID 1 is the only registry server. The child side sends fixed-length
// requests for the metadata of a single directory missing from its snapshot.
struct dir_reply {
    unsigned txid;
    int status;
    struct hub_dir dir;
};
#include "directory-index.inc"

// Both directory_mutation and regular file publication hold gate.
static const struct ws_acl *ws_acl_parent(const char *name) {
    const char *slash = strrchr(name, '/');
    if (!slash || slash == name)
        return NULL;
    char parent[sizeof boot_dirs[0].name];
    size_t n = slash - name;
    memcpy(parent, name, n);
    parent[n] = 0;
    const struct boot_dir *p = directory_slot(parent, 0);
    return p ? p->default_acl : NULL;
}

#ifdef FL_CORE_IMAGES
static uint64_t dir_serial;
static void retire_directory(uint64_t object) {
    long rc = volume_op(31, object, 0, NULL, 0);
    if (rc)
        volume_log("directory-retire", rc, 1);
}
#endif

#include "directory-publisher.inc"
#ifdef FL_CHILD
extern const char *exe_path;
#endif
static int directory_authorize(struct directory_peer *client, const struct peer_info *peer,
                               zx_koid_t publisher) {
#ifdef FL_CHILD
    mtx_lock(&gate);
    int rc = directory_acquire(client, peer, publisher);
    mtx_unlock(&gate);
    if (client->moved) {
        char text[96];
        snprintf(text, sizeof text, "FL_DIR_HANDOFF role=%u count=%u\n", client->role, client->moved);
        zx_debug_write(text, strlen(text));
        client->moved = 0;
    }
    return rc;
#else
    // Standalone volume probes have no child supervisors or lease transfer.
    (void)client;
    (void)peer;
    (void)publisher;
    return 0;
#endif
}

// Measure complete directory RPCs, including waits behind the registry
// worker and the native volume. Never include paths or label contents.
enum { DIR_READ, DIR_PUBLISH, DIR_CHANGE, DIR_RELABEL, DIR_LIST, DIR_ACL, DIR_KINDS };
static int directory_call(unsigned kind, zx_handle_t channel, zx_duration_t budget,
                          zx_channel_call_args_t *call, unsigned *bytes, unsigned *handles) {
    static _Atomic uint64_t count[DIR_KINDS], total[DIR_KINDS], peak[DIR_KINDS];
    zx_time_t begin = zx_clock_get_monotonic();
    int rc = zx_channel_call(channel, 0, zx_deadline_after(budget), call, bytes, handles);
    uint64_t us = (uint64_t)(zx_clock_get_monotonic() - begin) / 1000;
    uint64_t last = atomic_load_explicit(&peak[kind], memory_order_relaxed);
    while (us > last && !atomic_compare_exchange_weak_explicit(&peak[kind], &last, us,
                                                               memory_order_relaxed,
                                                               memory_order_relaxed)) {}
    uint64_t elapsed = atomic_fetch_add_explicit(&total[kind], us, memory_order_relaxed) + us;
    uint64_t n = atomic_fetch_add_explicit(&count[kind], 1, memory_order_relaxed) + 1;
    if (!(n & (n - 1)) || us >= 100000) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        char msg[168];
        snprintf(msg, sizeof msg, "FL_DIR_RPC pid=%u kind=%u n=%llu us=%llu total_us=%llu peak_us=%llu rc=%d\n",
                 pid, kind, (unsigned long long)n, (unsigned long long)us,
                 (unsigned long long)elapsed, (unsigned long long)(last > us ? last : us), rc);
        zx_debug_write(msg, strlen(msg));
    }
    return rc;
}

// Route installer-created backup bundle directories through the same owner,
// policy and filesystem checks as application directories. No ancestor of
// the per-bundle directory is an installer relabel target.
int hub_install_directory(const char *path) {
    if (!path || strstr(path, "//"))
        return 0;
    for (const char *p = path; (p = strchr(p, '/')); ++p) {
        if (!p[1] || (p[1] == '.' && (!p[2] || p[2] == '/' ||
            (p[2] == '.' && (!p[3] || p[3] == '/')))))
            return 0;
    }
    if (!strncmp(path, "/data/app/", 10))
        return 1;
    static const char service[] = "/data/service/el";
    static const char bundles_path[] = "/backup/bundles/";
    if (strncmp(path, service, sizeof service - 1))
        return 0;
    const char *p = path + sizeof service - 1;
    if ((*p != '1' && *p != '2') || p[1] != '/')
        return 0;
    p += 2;
    size_t digits = strspn(p, "0123456789");
    if (!digits || digits > 10 || strncmp(p + digits, bundles_path, sizeof bundles_path - 1))
        return 0;
    p += digits + sizeof bundles_path - 1;
    return *p && !strchr(p, '/');
}
#ifdef FL_CORE_IMAGES
#include "directory-transaction.inc"
#include "directory-label.inc"
#endif

// The registry is authoritative for names from other processes. Validate
// the entire directory subtree under gate before committing any changes.
static int child_path(const char *name, const char *parent, size_t n) {
    return !strncmp(name, parent, n) && name[n] == '/' && name[n + 1];
}
// Called under gate. Attribute failures without recording any pathname.
static int directory_not_empty(int published) {
    static unsigned counts[2];
    unsigned n = ++counts[published];
    if (n && !(n & (n - 1))) {
        char line[96];
        snprintf(line, sizeof line, "FL_DIR_NOT_EMPTY source=%s samples=%u\n",
                 published ? "bundle" : "directory", n);
        zx_debug_write(line, strlen(line));
    }
    return -ENOTEMPTY;
}
// Directory cookies and native file objects must survive a subtree rename
// even when the service has no local descriptor for an old publication.
static int bundle_subtree(const char *path, size_t n, const char *dest, size_t d, int commit) {
    char target[sizeof bundles[0].path];
    for (unsigned i = 0; i < bundle_capacity; ++i) {
        struct bundle_entry *file = &bundles[i];
        if (!child_path(file->path, path, n))
            continue;
        size_t tail = strlen(file->path + n);
        if (d + tail >= sizeof target)
            return -ENAMETOOLONG;
        memcpy(target, dest, d);
        memcpy(target + d, file->path + n, tail + 1);
        if (!commit) {
            if (!hub_bundle_path(target))
                return -EXDEV;
            if (*bundle_link(file->path) != i + 1)
                return -ESTALE;
            continue;
        }
        // Preflight excluded all destination children. Detach and relink
        // the same slot, including when both keys share a hash bucket.
        *bundle_link(file->path) = file->next;
        unsigned *link = bundle_link(target);
        strcpy(file->path, target);
        file->next = 0;
        *link = i + 1;
    }
    return 0;
}

static int directory_mutation(zx_koid_t publisher, const char *path, const struct hub_dir *dir,
                              const char *dest, int exclusive) {
    size_t n = strlen(path), d = dest ? strlen(dest) : 0;
    if (dest && (child_path(dest, path, n) || !strcmp(path, dest)))
        return -EINVAL;
    // bundle_subtree and bundle_link edits are protected by gate alone; pins
    // look up the bundle index under gate with generation tokens.
    mtx_lock(&gate);
    int rc = 0;
    struct boot_dir *entry = directory_slot(path, 0);
    struct hub_dir adjusted;
    if (dir && !entry) {
        struct ws_acl *access = NULL, *defaults = NULL;
        adjusted = *dir;
        rc = ws_acl_create(ws_acl_parent(path), &adjusted.mode, &access, &defaults);
        if (rc) {
            mtx_unlock(&gate);
            return rc;
        }
        entry = directory_slot(path, 1);
        if (!entry) {
            free(access);
            free(defaults);
        } else {
            entry->access_acl = access;
            entry->default_acl = defaults;
        }
        dir = &adjusted;
    }
    struct boot_dir *victim = dest ? directory_slot(dest, 0) : entry;
#ifdef FL_CORE_IMAGES
    uint64_t retire = 0;
#endif
    if (!entry && dir)
        rc = -ENOSPC;
    else if (dest && exclusive && victim)
        rc = -EEXIST;
    else if (publisher != 1 && ((entry && entry->name[0] && entry->publisher != publisher) ||
             (victim && victim->name[0] && victim->publisher != publisher)))
        rc = -EACCES;
#ifdef FL_CORE_IMAGES
    else if ((entry && entry->relabeling) || (victim && victim->relabeling))
        rc = -EBUSY;
    // Ordinary ownership/mode publication cannot replace a native label
    // or discard an inode with a directory policy.
    else if (dir && entry && entry->object && strcmp(entry->dir.label, dir->label))
        rc = -ESTALE;
#endif
    if (!dir && !rc) {
        const char *empty = dest ? dest : path;
        size_t len = dest ? d : n;
        for (unsigned i = 0; i < dir_high && !rc; ++i) {
            const struct boot_dir *child = &boot_dirs[i];
            if (child_path(child->name, empty, len))
                rc = directory_not_empty(0);
            else if (dest && child_path(child->name, path, n)) {
                if (publisher != 1 && child->publisher != publisher)
                    rc = -EACCES;
#ifdef FL_CORE_IMAGES
                else if (child->relabeling)
                    rc = -EBUSY;
#endif
                else if (d + strlen(child->name + n) >= sizeof child->name)
                    rc = -ENAMETOOLONG;
            }
        }
        for (unsigned i = 0; i < bundle_capacity && !rc; ++i)
            if (child_path(bundles[i].path, empty, len))
                rc = directory_not_empty(1);
        if (!rc && !entry)
            rc = -ENOENT;
        if (!rc && dest)
            rc = bundle_subtree(path, n, dest, d, 0);
    }
    if (rc)
        goto unlock;
    if (victim) {
#ifdef FL_CORE_IMAGES
        if (!dir) {
            retire = victim->object;
            victim->object = 0;
        }
        victim->revision = ++dir_serial;
#endif
        if (dir) {
            if (!entry->name[0]) {
                strcpy(entry->name, path);
                directory_index(entry);
            }
            ws_acl_chmod(entry->access_acl, dir->mode);
            entry->publisher = publisher;
            entry->dir = *dir;
        } else {
            directory_release(victim);
        }
    }
    if (dest) {
        bundle_subtree(path, n, dest, d, 1);
        for (unsigned i = 0; i < dir_high; ++i) {
            struct boot_dir *item = &boot_dirs[i];
            if (item != entry && !child_path(item->name, path, n))
                continue;
            directory_unindex(item);
            memmove(item->name + d, item->name + n, strlen(item->name + n) + 1);
            memcpy(item->name, dest, d);
            directory_index(item);
#ifdef FL_CORE_IMAGES
            item->revision = ++dir_serial;
#endif
        }
    }
unlock:
    mtx_unlock(&gate);
#ifdef FL_CORE_IMAGES
    if (retire)
        retire_directory(retire);
#endif
    return rc;
}

static int valid_directory_name(const char *path) {
    if (!path[511] && storage_mount_tree(path))
        return 1;
    return !path[511] && !strncmp(path, "/data/", 6) && path[6] && !strstr(path, "/../") &&
           strcmp(path + strlen(path) - 3, "/..");
}
static void reply_provision(zx_handle_t server, struct directory_peer *client, const struct directory_message *msg) {
    const struct request *r = &msg->req;
    const unsigned *ids = r->peer.ids;
    const char *domain = r->peer.domain;
    const struct hub_dir *d = &msg->dir;
    struct watch_reply result = {r->txid, -EACCES};
    const char *dest = msg->destination[0] ? msg->destination : NULL;
    if (ids[0] > 1 && ids[0] < FL_PID_LIMIT && !domain[127] &&
        valid_directory_name(r->path) && (!dest || (!d->mode && valid_directory_name(dest))) &&
        storage_directory_scope(!ids[1] && !ids[2] && !strcmp(domain, "u:r:storage_daemon:s0"),
                                r->path, dest) &&
        !d->label[255] && (!d->mode || d->mode >> 12 == 4) &&
        ((!ids[1] && !ids[2] && !strcmp(domain, "u:r:storage_daemon:s0")) ||
         (ids[1] == 3060 && !strcmp(domain, "u:r:installs:s0")))) {
        zx_info_handle_basic_t info;
        if (!zx_object_get_info(server, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
            result.status = directory_authorize(client, &r->peer, info.koid);
            if (!result.status)
                result.status = directory_mutation(info.koid, r->path, d->mode ? d : NULL, dest, !!r->ticket);
        }
    }
    zx_channel_write(server, 0, &result, sizeof result, NULL, 0);
}

static int directory_request(const char *path, const struct hub_dir *dir, const char *dest, int exclusive) {
    if (!registry)
        return -ENODEV;
    if (!path[0] || strlen(path) >= sizeof boot_dirs[0].name ||
        (dest && (!dest[0] || strlen(dest) >= sizeof boot_dirs[0].name)))
        return -EINVAL;
    struct directory_message msg = {.req.bind = -2, .req.ticket = !!exclusive};
    unsigned *ids = msg.req.peer.ids;
    guest_ids(&ids[0], &ids[1], &ids[2]);
    if (ids[0] == 1)
        return directory_mutation(1, path, dir, dest, exclusive);
    if (!storage_directory_scope(!ids[1] && !ids[2] &&
                                 !strcmp(guest_domain(), "u:r:storage_daemon:s0"), path, dest))
        return -EXDEV;
    strcpy(msg.req.path, path);
    strcpy(msg.req.peer.domain, guest_domain());
#ifdef FL_CHILD
    if (!directory_image(&msg.req.peer, exe_path))
        return -EACCES;
#endif
    if (dir)
        msg.dir = *dir;
    if (dest)
        strcpy(msg.destination, dest);
    struct watch_reply reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = directory_call(dir ? DIR_PUBLISH : DIR_CHANGE, registry, 2000000000, &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return reply.status;
}
int hub_directory_update(const char *path, const struct hub_dir *dir) {
    return directory_request(path, dir, NULL, 0);
}
int hub_directory_move(const char *path, const char *dest, int exclusive) {
    if (!dest)
        return -EINVAL;
    return directory_request(path, NULL, dest, exclusive);
}

#include "directory-lookup.inc"
static void reply_directory(zx_handle_t server, const struct request *req) {
    struct dir_reply reply = {.txid = req->txid, .status = -EINVAL};
    if (!req->path[sizeof req->path - 1])
        reply.status = directory_read_checked(req->path, &reply.dir);
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_directory_read(const char *path, struct hub_dir *dir) {
    struct request req = {.bind = -1};
    if (!registry)
        return -ENODEV;
    if (strlen(path) >= sizeof req.path)
        return -ENAMETOOLONG;
    strcpy(req.path, path);
    struct dir_reply reply = {0};
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    zx_handle_t channel = metadata_channel(path);
    int rc = directory_call(DIR_READ, channel, 2000000000, &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles || reply.status > 0)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (reply.status)
        return reply.status;
    if (reply.dir.mode >> 12 != 4 || reply.dir.label[sizeof reply.dir.label - 1])
        return -EIO;
    *dir = reply.dir;
    return 0;
}

int hub_directory_lookup(const char *path, struct hub_dir *dir) {
    return !hub_directory_read(path, dir);
}

#ifdef FL_CHILD
#include "installer-file.inc"
#endif
static void reply_children(zx_handle_t server, const struct directory_peer *client, const struct request *req) {
    struct hub_children page = {.txid = req->txid};
    if (!req->path[511] && req->path[0] == '/' && req->ticket < HUB_CHILD_LIMIT) {
        size_t n = strlen(req->path);
        // Keep the existing cookie range. Listing grants no content rights.
        int reader = bundle_reader(&req->peer);
#ifdef FL_CHILD
        zx_koid_t publisher = directory_role(&req->peer) == DIRECTORY_INSTALLER &&
                              !strncmp(req->path, public_bundle_root, sizeof public_bundle_root - 1)
                                  ? installer_publisher(server) : 0;
#else
        (void)client;
#endif
        mtx_lock(&gate);
        int installer = 0;
#ifdef FL_CHILD
        installer = publisher && !installer_lease(client, &req->peer, publisher) &&
                    !installer_parent(publisher, req->path);
#endif
        const unsigned base = HUB_DIR_LIMIT;
        const unsigned capacity = sizeof page.entries / sizeof page.entries[0];
        unsigned cursor = 0, start = (unsigned)req->ticket;
        do {
            unsigned child = directory_child_at(req->path, n, start, &cursor);
            if (!child)
                break;
            page.entries[page.count].slot = child - 1;
            strcpy(page.entries[page.count++].path, boot_dirs[child - 1].name);
        } while (cursor && page.count < capacity);
        unsigned limit = reader || installer ? bundle_capacity : 0;
        for (unsigned i = start > base ? start - base : 0; i < limit && page.count < capacity; ++i) {
            const char *path = bundles[i].path;
            if (strncmp(path, req->path, n) || path[n] != '/' || !path[n + 1] ||
                strchr(path + n + 1, '/'))
                continue;
#ifdef FL_CHILD
            if (installer && !installer_public(&bundles[i]))
                continue;
#endif
            page.entries[page.count].slot = base + i;
            strcpy(page.entries[page.count++].path, path);
        }
        mtx_unlock(&gate);
    }
    zx_channel_write(server, 0, &page, sizeof page, NULL, 0);
}

int hub_directory_children(const char *path, unsigned start, struct hub_children *page) {
    struct request req = {.bind = -3, .ticket = start};
    if (!registry || strlen(path) >= sizeof req.path || start >= HUB_CHILD_LIMIT) {
        page->count = 0;
        return 0;
    }
    strcpy(req.path, path);
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    if (strlen(guest_domain()) < sizeof req.peer.domain)
        strcpy(req.peer.domain, guest_domain());
#ifdef FL_CHILD
    if (directory_role(&req.peer) == DIRECTORY_INSTALLER && !directory_image(&req.peer, exe_path))
        req.peer.domain[0] = 0; // Directory-only visibility for other executables.
#endif
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = page, .rd_num_bytes = sizeof *page};
    if (directory_call(DIR_LIST, registry, 2000000000, &call, &bytes, &handles) ||
        bytes != sizeof *page || handles || page->count > sizeof page->entries / sizeof page->entries[0])
        return -5;
    for (unsigned i = 0; i < page->count; ++i) {
        unsigned slot = page->entries[i].slot;
        if (slot < start || slot >= HUB_CHILD_LIMIT || page->entries[i].path[511])
            return -5;
        start = slot + 1;
    }
    return 0;
}
