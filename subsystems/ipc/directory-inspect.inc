// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/el5-path.h"

// A lookup is never a publisher acquisition. In particular a replacement
// service cannot take over a previous generation by presenting its path.
static int el5_publisher(const struct directory_peer *client, const struct peer_info *peer,
                         zx_koid_t publisher) {
    if (client->role != DIRECTORY_INSTALLER || directory_role(peer) != DIRECTORY_INSTALLER)
        return -EACCES;
    return publisher_check(client, peer, publisher, DIRECTORY_INSTALLER);
}

static int el5_matches(const struct boot_dir *entry, const struct hub_dir *dir) {
    return entry->dir.uid == dir->uid && entry->dir.gid == dir->gid &&
           entry->dir.mode == dir->mode && !strcmp(entry->dir.label, dir->label);
}

static int directory_el5(const struct directory_peer *client, const struct peer_info *peer,
                                 zx_koid_t publisher, const char *path, const struct hub_dir *dir, const uint8_t *id, unsigned verify_only) {
    if (!fl_el5_target(path) || dir->mode >> 12 != 4 || !dir->label[0] || dir->label[255])
        return -EACCES;
    mtx_lock(&gate);
    int rc = el5_publisher(client, peer, publisher);
    struct boot_dir *entry = rc ? NULL : directory_slot(path, 0);
    if (!rc)
        rc = !entry ? -ENOENT : entry->publisher != publisher ? -EACCES :
             entry->relabeling ? -EBUSY : !entry->revision || !el5_matches(entry, dir) ? -ESTALE :
             !entry->object ? -ENODATA : 0;
    if (rc) {
        mtx_unlock(&gate);
        return rc;
    }
    // Share the reservation with relabel, directory mutation and lease
    // handoff. The token is not a revision and never becomes an object.
    uint64_t revision = entry->revision, object = entry->object;
    uint64_t token = entry->relabeling = ++dir_serial;
    entry->label_epoch = token;
#ifdef FL_EXCLUSIVE_DIRECTORY_LABELS
    entry->verified_revision = 0;
#endif
    char label[sizeof dir->label];
    strcpy(label, dir->label);
    struct fl_app_policy request = {0};
    if (id) {
        const struct directory_lease *storage = &directory_leases[DIRECTORY_STORAGE];
        request.publisher = storage->closed ? 0 : storage->publisher;
        request.owner = dir->uid;
        request.verify_only = verify_only;
        request.kind = fl_el5_target(path);
        const char *s = path + sizeof("/data/app/el5/") - 1;
        while (*s >= '0' && *s <= '9')
            request.user = request.user * 10 + (*s++ - '0');
        strcpy(request.component, strrchr(path, '/') + 1);
        strcpy(request.label, label);
        memcpy(request.id, id, 8);
    }
    mtx_unlock(&gate);

    long result = !id ? volume_op(FL_VOLUME_DIRECTORY_INSPECT, object, 0, label, strlen(label) + 1) :
                  !request.publisher ? -126 :
                  volume_op(FL_VOLUME_APP_POLICY, object, 0, &request, sizeof request);

    mtx_lock(&gate);
    rc = el5_publisher(client, peer, publisher);
    if (!rc && id && request.publisher && (directory_leases[DIRECTORY_STORAGE].closed ||
        request.publisher != directory_leases[DIRECTORY_STORAGE].publisher))
        rc = -ESTALE;
    int reserved = entry->relabeling == token;
    if (!rc && (!reserved || entry->revision != revision || entry->publisher != publisher ||
                entry->object != object || strcmp(entry->name, path) || !el5_matches(entry, dir)))
        rc = -ESTALE;
    if (reserved)
        entry->relabeling = 0;
    mtx_unlock(&gate);
    if (rc)
        return rc;
    return result > 0 || result < -4095 ? -EIO : (int)result;
}
