// SPDX-License-Identifier: GPL-2.0-only
// Under gate. Metadata reads must not acquire or transfer a service lease.
static int installer_lease(const struct directory_peer *client, const struct peer_info *peer,
                           zx_koid_t publisher) {
    if (directory_role(peer) != DIRECTORY_INSTALLER || client->role != DIRECTORY_INSTALLER ||
        publisher <= 1 || client->publisher != publisher || client->pid != peer->ids[0])
        return -EACCES;
    return publisher_check(client, peer, publisher, DIRECTORY_INSTALLER) ? -ESTALE : 0;
}

static int installer_parent(zx_koid_t publisher, const char *path) {
    const struct boot_dir *parent = directory_slot(path, 0);
    if (!parent)
        return -ENOENT;
    if (parent->publisher != publisher)
        return -EACCES;
    if (parent->dir.mode >> 12 != 4)
        return -ENOTDIR;
#ifdef FL_CORE_IMAGES
    if (parent->relabeling)
        return -EBUSY;
#endif
    return 0;
}

static int installer_public(const struct bundle_entry *entry) {
    return entry->mode >> 12 == 8 && (entry->mode & 4) && hub_bundle_path(entry->path);
}

// Resolve the name and unlink under one lock. Unlike withdrawal by the
// publisher, POSIX unlink of an absent name must fail. DAC and capabilities
// are checked by the guest supervisor with the effective credentials.
static int installer_index_file(const struct directory_peer *client, const struct peer_info *peer,
                                zx_koid_t publisher, const char *path, int remove,
                                struct bundle_reply *reply, uint64_t *retired) {
    if (!hub_bundle_path(path) || directory_role(peer) != DIRECTORY_INSTALLER)
        return -EACCES;
    unsigned slot = *bundle_link(path);
    // O_CREAT|O_EXCL may precede the first directory publication. A direct,
    // authenticated child may detect a miss without taking the lease.
    if (!slot && !client->role && !remove)
        return publisher_check(client, peer, publisher, DIRECTORY_INSTALLER) ? -EACCES : -ENOENT;
    int rc = installer_lease(client, peer, publisher);
    if (rc)
        return rc;
    if (!slot)
        return -ENOENT;
    char parent[512];
    size_t n = strrchr(path, '/') - path;
    memcpy(parent, path, n);
    parent[n] = 0;
    rc = installer_parent(publisher, parent);
    if (rc)
        return rc;
    struct bundle_entry *entry = &bundles[slot - 1];
    if (!installer_public(entry))
        return -EACCES;
    uint64_t object = 0;
#ifdef FL_CORE_IMAGES
    object = entry->object;
#endif
    if (!object && !entry->vmo)
        return -ESTALE;
    if (remove) {
        rc = bundle_update(path, 0, &entry);
        if (!rc)
            *retired = object;
        return rc;
    }
    reply->size = entry->size;
    reply->mode = entry->mode;
    return 0;
}
