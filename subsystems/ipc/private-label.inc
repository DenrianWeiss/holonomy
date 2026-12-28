// SPDX-License-Identifier: GPL-2.0-only
// Private installer data stays in its original VMO. Only an inspect-only
// reference crosses the supervisor channel. The ext4 metadata inode has no
// public name, bundle slot or file bytes. Each channel owns its generations.
enum { HUB_PRIVATE_LABEL = -39, HUB_PRIVATE_DROP = -40 };
struct private_label_request {
    struct request req;
    char old[256], target[256];
};
struct private_inode {
    zx_koid_t source;
    uint64_t object;
    struct private_inode *next;
};

static void retire_private(struct private_inode **link) {
    struct private_inode *inode = *link;
    *link = inode->next;
    volume_drop(inode->object);
    free(inode);
}

static int change_private_label(struct private_inode **head, struct private_label_request *msg,
                                zx_handle_t proof) {
    const struct peer_info *peer = &msg->req.peer;
    zx_info_handle_basic_t info;
    int drop = msg->req.bind == HUB_PRIVATE_DROP;
    if (!volume_channel)
        return -ENODEV;
    if (!proof || zx_object_get_info(proof, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO || info.rights != (ZX_RIGHT_INSPECT | ZX_RIGHT_TRANSFER))
        return -EACCES;
    if (!drop && (peer->ids[0] <= 1 || peer->ids[0] >= FL_PID_LIMIT ||
                  peer->ids[1] != 3060 || peer->domain[127] ||
                  strcmp(peer->domain, "u:r:installs:s0") ||
                  !msg->old[0] || msg->old[255] || !msg->target[0] || msg->target[255]))
        return -EACCES;

    // private_files belongs to one connection thread; volume_lock (via
    // instrumented wrappers) only brackets list pointer edits consistently
    // with hub.c disconnect cleanup. All label RPCs run outside all locks.
    if (drop) {
        struct private_inode *inode = NULL;
        volume_meta_lock();
        for (struct private_inode **link = head; *link; link = &(*link)->next) {
            if ((*link)->source == info.koid) {
                inode = *link;
                *link = inode->next;
                break;
            }
        }
        volume_meta_unlock();
        if (!inode)
            return -ENOENT;
        volume_drop(inode->object);
        free(inode);
        return 0;
    }

    struct private_inode **link = head;
    while (*link && (*link)->source != info.koid)
        link = &(*link)->next;
    int rc;
    if (!*link) {
        struct private_inode *inode = calloc(1, sizeof *inode);
        if (!inode)
            return -ENOMEM;
        inode->source = info.koid;
        inode->object = volume_alloc_id();
        rc = (int)volume_op(1, inode->object, 0, NULL, 0);
        if (!rc)
            rc = (int)volume_op(FL_VOLUME_FILE_SETLABEL, inode->object, 1,
                                (void *)msg->old, strlen(msg->old) + 1);
        // The native SETLABEL handler also verifies the new xattr by readback.
        if (!rc)
            rc = (int)volume_op(FL_VOLUME_FILE_SETLABEL, inode->object, 2,
                                (void *)msg->target, strlen(msg->target) + 1);
        if (rc) {
            volume_drop(inode->object);
            free(inode);
            return rc;
        }
        volume_meta_lock();
        inode->next = *link;
        *link = inode;
        volume_meta_unlock();
        return 0;
    }

    uint64_t object = (*link)->object;
    char actual[sizeof msg->old];
    long n = volume_op(FL_VOLUME_FILE_GETLABEL, object, 0, actual, sizeof actual);
    if (n < 0 || (size_t)n != strlen(msg->old) + 1 || memcmp(actual, msg->old, n))
        return n < 0 ? (int)n : -ESTALE;
    return (int)volume_op(FL_VOLUME_FILE_SETLABEL, object, 2,
                          (void *)msg->target, strlen(msg->target) + 1);
}

static int private_inode_call(zx_handle_t vmo, const char *old, const char *target) {
    struct private_label_request msg = {0};
    if (!registry || !vmo)
        return -EINVAL;
    if (target) {
        if (!*target || !old || !*old || strlen(old) >= sizeof msg.old ||
            strlen(target) >= sizeof msg.target)
            return -EINVAL;
        strcpy(msg.old, old);
        strcpy(msg.target, target);
        msg.req.bind = HUB_PRIVATE_LABEL;
    } else {
        msg.req.bind = HUB_PRIVATE_DROP;
    }
    guest_ids(&msg.req.peer.ids[0], &msg.req.peer.ids[1], &msg.req.peer.ids[2]);
    strcpy(msg.req.peer.domain, guest_domain());
    zx_handle_t proof;
    if (zx_handle_duplicate(vmo, ZX_RIGHT_TRANSFER | ZX_RIGHT_INSPECT, &proof))
        return -EACCES;
    struct watch_reply reply;
    uint32_t bytes, count;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .wr_handles = &proof, .wr_num_handles = 1,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(FL_VOLUME_TRANSACTION_NS),
                             &call, &bytes, &count);
    if (rc || count || bytes != sizeof reply)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return reply.status;
}
int hub_private_relabel(zx_handle_t vmo, const char *old, const char *target) {
    return target ? private_inode_call(vmo, old, target) : -EINVAL;
}
int hub_private_release(zx_handle_t vmo) {
    return private_inode_call(vmo, NULL, NULL);
}
