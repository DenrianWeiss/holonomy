// SPDX-License-Identifier: GPL-2.0-only
// ACL reads and mutations travel through the per-boot registry, just like
// inode metadata. No guest pointers or unverified koids are dereferenced.
enum { HUB_WORKSPACE_ACL = -149 };
struct ws_acl_message {
    struct request req;
    unsigned action, defaults, flags, owner, length, file;
    unsigned char bytes[HUB_ACL_MAX];
};
struct ws_acl_reply {
    unsigned txid;
    int status;
    unsigned mode, uid, gid;
    unsigned char bytes[HUB_ACL_MAX];
};

static int ws_acl_apply(struct ws_acl_message *m, struct ws_acl_reply *r,
                        struct ws_acl **slot, unsigned *mode, unsigned owner) {
    int rc = ws_acl_op(slot, mode, owner, m->owner, m->action, m->flags, m->defaults,
                       m->action == ACL_READ ? r->bytes : m->bytes, m->length);
    r->mode = *mode;
    return rc;
}

static int ws_acl_dispatch(struct ws_acl_message *m, struct ws_acl_reply *r,
                           zx_handle_t *handles, unsigned count) {
    if (m->length > sizeof m->bytes || m->defaults > 1 || m->file > 1 || count != m->file ||
        !memchr(m->req.path, 0, sizeof m->req.path))
        return -EINVAL;
    const char *path = m->req.path;
    int rc = -ENOENT;
    if (!m->file) {
        if (!valid_directory_name(path))
            return rc;
        mtx_lock(&gate);
        struct boot_dir *entry = directory_slot(path, 0);
        if (entry) {
#ifdef FL_CORE_IMAGES
            if (entry->relabeling && m->action != ACL_READ)
                rc = -EBUSY;
            else
#endif
            {
                r->uid = entry->dir.uid;
                r->gid = entry->dir.gid;
                rc = ws_acl_apply(m, r, m->defaults ? &entry->default_acl : &entry->access_acl,
                                  &entry->dir.mode, entry->dir.uid);
#ifdef FL_CORE_IMAGES
                if (!rc && m->action != ACL_READ)
                    entry->revision = ++dir_serial;
#endif
            }
        }
        mtx_unlock(&gate);
        return rc;
    }
    zx_info_handle_basic_t info;
    if (zx_object_get_info(handles[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO)
        return -EINVAL;
    pthread_mutex_lock(&wsfile_gate);
    struct wsfile_slot *s = wsf_find_locked(path, NULL);
    if (!s || s->koid != info.koid) {
        // An open descriptor survives renames, exchanges and unlink. Never
        // transfer its ACL to a different file now occupying the same path.
        rc = s ? -ESTALE : -ENOENT;
        s = NULL;
        for (unsigned i = 0; i < WSF_SLOTS; ++i)
            if (wsf_slots[i].vmo && wsf_slots[i].koid == info.koid) {
                s = &wsf_slots[i];
                break;
            }
    }
    if (s) {
        r->uid = s->info.uid;
        r->gid = s->info.gid;
        if (m->defaults) {
            r->mode = s->info.mode;
            rc = m->action == ACL_WRITE ? -EOPNOTSUPP : -ENODATA;
        } else {
            rc = ws_acl_apply(m, r, &s->access_acl, &s->info.mode, s->info.uid);
            if (!rc && s->links > 1 && m->action == ACL_WRITE)
                wsf_update_links_locked(s);
        }
    }
    pthread_mutex_unlock(&wsfile_gate);
    return rc;
}

static void reply_ws_acl(zx_handle_t server, struct ws_acl_message *m,
                         zx_handle_t *handles, unsigned count) {
    struct ws_acl_reply r = {.txid = m->req.txid};
    r.status = ws_acl_dispatch(m, &r, handles, count);
    zx_handle_close_many(handles, count);
    size_t len = offsetof(struct ws_acl_reply, bytes) + (r.status > 0 ? (unsigned)r.status : 0);
    zx_channel_write(server, 0, &r, len, NULL, 0);
}

static int ws_acl_rpc(const char *path, zx_handle_t vmo, int defaults, unsigned action,
                      const void *data, size_t size, unsigned flags, unsigned owner,
                      void *out, size_t maxlen, unsigned *mode, unsigned *uid, unsigned *gid) {
    if (!registry)
        return -ENODEV;
    struct ws_acl_message m = {.req.bind = HUB_WORKSPACE_ACL, .action = action,
                               .defaults = (unsigned)defaults, .flags = flags,
                               .owner = owner, .file = !!vmo};
    if (!path || (!*path && !vmo))
        return -ENOENT;
    if (strlen(path) >= sizeof m.req.path)
        return -ENAMETOOLONG;
    if (size > sizeof m.bytes)
        return -E2BIG;
    if (!data && size)
        return -EINVAL;
    strcpy(m.req.path, path);
    if (data && size)
        memcpy(m.bytes, data, size);
    m.length = (unsigned)size;
    zx_handle_t send = 0;
    if (!registry_owner && vmo && zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &send))
        return -EIO;
    struct ws_acl_reply r;
    unsigned n, count;
    zx_channel_call_args_t call = {
        .wr_bytes = &m, .wr_num_bytes = offsetof(struct ws_acl_message, bytes) + (unsigned)size,
        .wr_handles = &send, .wr_num_handles = !!vmo,
        .rd_bytes = &r, .rd_num_bytes = sizeof r,
    };
    if (registry_owner) {
        // PID 1 shares the hub's address space and takes the same locks,
        // so provisioning never waits on its own registry channel.
        r.status = ws_acl_dispatch(&m, &r, &vmo, !!vmo);
    } else {
        // Do not abandon a pending mutation and then report a false failure.
        int rc = action == ACL_READ ?
            directory_call(DIR_ACL, registry, 2000000000, &call, &n, &count) :
            zx_channel_call(registry, 0, ZX_TIME_INFINITE, &call, &n, &count);
        const size_t header = offsetof(struct ws_acl_reply, bytes);
        if (rc || count || n < header || (r.status > 0 && action != ACL_READ) ||
            (r.status > 0 ? (unsigned)r.status : 0u) != n - header)
            return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    }
    if (r.status >= 0 || r.status == -ENODATA) {
        if (mode)
            *mode = r.mode;
        if (uid)
            *uid = r.uid;
        if (gid)
            *gid = r.gid;
    }
    if (r.status > 0 && maxlen) {
        if ((size_t)r.status > maxlen)
            return -ERANGE;
        if (!out)
            return -EFAULT;
        memcpy(out, r.bytes, (size_t)r.status);
    }
    return r.status;
}

long hub_acl_get(const char *path, zx_handle_t vmo, int defaults, void *bytes, size_t size,
                 unsigned *mode, unsigned *uid, unsigned *gid) {
    return ws_acl_rpc(path, vmo, defaults, ACL_READ, NULL, 0, 0, 0, bytes, size, mode, uid, gid);
}
int hub_acl_set(const char *path, zx_handle_t vmo, int defaults, const void *bytes, size_t size,
                unsigned flags, unsigned owner, unsigned *mode) {
    return ws_acl_rpc(path, vmo, defaults, bytes ? ACL_WRITE : ACL_REMOVE, bytes, size,
                      flags, owner, NULL, 0, mode, NULL, NULL);
}
