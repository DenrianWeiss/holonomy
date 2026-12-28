// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Only the storage daemon's own supervisor can originate these RPCs.
// The private endpoint is pinned to a direct child by PID 1 at launch.
extern unsigned guest_real_uid(void);
static int storage_caller(const struct peer_info *peer) {
    return peer->ids[0] > 1 && peer->ids[0] < FL_PID_LIMIT &&
           directory_role(peer) == DIRECTORY_STORAGE;
}

static int storage_client(const struct peer_info *peer) {
    return storage_caller(peer) && !guest_real_uid() && directory_image(peer, exe_path);
}

static int storage_begin(zx_handle_t server, struct directory_peer *client,
                         const struct peer_info *peer, zx_koid_t *publisher) {
    if (!storage_caller(peer))
        return -EACCES;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(server, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -EIO;
    *publisher = info.koid;
    // The first request may precede directory publication.
    return directory_authorize(client, peer, *publisher);
}

static int storage_current(const struct directory_peer *client, const struct peer_info *peer,
                           zx_koid_t publisher) {
    // Recheck after potentially blocking volume I/O. In particular, never
    // expose a successful reply or an ENOSYS fallback to a stale generation.
    mtx_lock(&gate);
    int current = client->role == DIRECTORY_STORAGE &&
                  !publisher_check(client, peer, publisher, DIRECTORY_STORAGE);
    mtx_unlock(&gate);
    return current;
}
