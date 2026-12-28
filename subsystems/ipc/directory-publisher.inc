// SPDX-License-Identifier: GPL-2.0-only
// PID 1 owns these records. No peer-provided PID or credentials alone can
// acquire another channel's publications. Each supervisor checks the image
// and effective credentials before its private RPC. PID 1 also pins the
// direct child at channel creation and checks its generation and real UID.
struct directory_peer {
    unsigned pid, generation, role, moved;
    zx_koid_t publisher;
};
#ifdef FL_CHILD
enum { DIRECTORY_STORAGE = 1, DIRECTORY_INSTALLER = 2, DIRECTORY_FOUNDATION = 3,
       DIRECTORY_HUKS = 4, DIRECTORY_ACCOUNT = 5, DIRECTORY_COMPANION = 6 };
static struct directory_lease {
    zx_koid_t publisher;
    int closed;
} directory_leases[DIRECTORY_COMPANION + 1];

static unsigned directory_role(const struct peer_info *peer) {
    if (peer->domain[127])
        return 0;
    if (!peer->ids[1] && !peer->ids[2] && !strcmp(peer->domain, "u:r:storage_daemon:s0"))
        return DIRECTORY_STORAGE;
    if (peer->ids[1] == 3060 && !strcmp(peer->domain, "u:r:installs:s0"))
        return DIRECTORY_INSTALLER;
    if (peer->ids[1] == 3510 && !strcmp(peer->domain, "u:r:huks_service:s0"))
        return DIRECTORY_HUKS;
    if (peer->ids[1] == 3058 && !strcmp(peer->domain, "u:r:accountmgr:s0"))
        return DIRECTORY_ACCOUNT;
    if (peer->ids[1] == 6668 && !strcmp(peer->domain, "u:r:cadaemon:s0"))
        return DIRECTORY_COMPANION;
    return 0;
}

static int directory_image(const struct peer_info *peer, const char *image) {
    unsigned role = directory_role(peer);
    return image && role && !strcmp(image, role == DIRECTORY_STORAGE ?
                                    "/system/bin/storage_daemon" : "/system/bin/sa_main");
}

// foundation.cfg launches sa_main with the foundation UID, the first
// configured group (system) as primary GID, and a dedicated SELinux domain.
// Keep this role out of directory_role and directory_image: a file service
// lease never confers the right to provision or relabel directories.
static int workspace_identity(const struct peer_info *peer) {
    return peer && !peer->domain[127] && peer->ids[1] == 5523 && peer->ids[2] == 1000 &&
           !strcmp(peer->domain, "u:r:foundation:s0");
}
static inline int workspace_image(const struct peer_info *peer, const char *image) {
    return workspace_identity(peer) && image && !strcmp(image, "/system/bin/sa_main");
}

// Caller holds gate. The old server thread is the sole authority on peer
// closure. Draining the last request before releasing the lease prevents
// a queued operation from racing with a replacement supervisor.
static void directory_closed(const struct directory_peer *client) {
    if (client->role && directory_leases[client->role].publisher == client->publisher)
        directory_leases[client->role].closed = 1;
}
static int publisher_check(const struct directory_peer *client, const struct peer_info *peer,
                           zx_koid_t publisher, unsigned role) {
    if (!role || client->pid <= 1 || !client->generation || peer->ids[0] != client->pid ||
        publisher <= 1 || (client->role && (client->role != role || client->publisher != publisher)) ||
        !guest_directory_child(client->pid, client->generation, peer->ids[1]))
        return -EACCES;
    const struct directory_lease *lease = &directory_leases[role];
    if (client->role)
        return lease->publisher == publisher && !lease->closed ? 0 : -EACCES;
    if (lease->publisher == publisher)
        return -EACCES;
    return lease->publisher && !lease->closed ? -EBUSY : 0;
}
static void publisher_bind(struct directory_peer *client, unsigned role, zx_koid_t publisher) {
    client->role = role;
    client->publisher = publisher;
    directory_leases[role] = (struct directory_lease){.publisher = publisher};
}
static inline int workspace_acquire(struct directory_peer *client, const struct peer_info *peer,
                                    zx_koid_t publisher) {
    if (!workspace_identity(peer))
        return -EACCES;
    int rc = publisher_check(client, peer, publisher, DIRECTORY_FOUNDATION);
    if (!rc && !client->role)
        publisher_bind(client, DIRECTORY_FOUNDATION, publisher);
    return rc;
}
static int directory_acquire(struct directory_peer *client, const struct peer_info *peer,
                             zx_koid_t publisher) {
    unsigned role = directory_role(peer);
    int rc = publisher_check(client, peer, publisher, role);
    if (rc || client->role)
        return rc;
    const struct directory_lease *lease = &directory_leases[role];
    if (lease->publisher) {
#ifdef FL_CORE_IMAGES
        for (unsigned i = 0; i < dir_high; ++i)
            if (boot_dirs[i].publisher == lease->publisher && boot_dirs[i].relabeling)
                return -EBUSY;
#endif
        for (unsigned i = 0; i < dir_high; ++i) {
            struct boot_dir *entry = &boot_dirs[i];
            if (!entry->name[0] || entry->publisher != lease->publisher)
                continue;
            entry->publisher = publisher;
            ++client->moved;
#ifdef FL_CORE_IMAGES
            entry->revision = ++dir_serial;
#endif
        }
    }
    publisher_bind(client, role, publisher);
    return 0;
}
#endif
