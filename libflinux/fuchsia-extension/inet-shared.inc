// SPDX-License-Identifier: GPL-2.0-only
// An inet descriptor owns a worker channel, a readiness event, and (once
// shared) a mapping of the open description. The worker retains the original
// socket, including its creation namespace, protocol and pending data.
static int inet_share_export(unsigned fd, zx_handle_t parts[3]) {
    unsigned lead = description(fd);
    struct guest_handle *h = &handles[lead];
    if (!handles[fd].inet_ch || !handles[fd].event || (file_status(fd) & 3) != 2)
        return -EBADF;
    if (!h->event_state) {
        char owner_name[128];
        int rc = rights_owner(fd, owner_name);
        if (rc)
            return rc;
        if (create_description_state(lead))
            return -ENOMEM;
        struct event_state *s = h->event_state;
        s->inet_family = inet_fd_fam[lead];
        strcpy(s->inet_owner, owner_name);
        atomic_init(&s->inet_timeout[0], h->timeout[0]);
        atomic_init(&s->inet_timeout[1], h->timeout[1]);
    }
    zx_handle_t ch;
    if (inet_clone_channel(handles[fd].inet_ch, &ch))
        return -EMFILE;
    parts[0] = ch;
    if (zx_handle_duplicate(handles[fd].event, ZX_RIGHT_SAME_RIGHTS, &parts[1]) ||
        zx_handle_duplicate(h->event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[2])) {
        zx_handle_close_many(parts, 3);
        return -ENOMEM;
    }
    return 0;
}

// Keep all three handles with the caller until validation and mapping succeed.
// A fork inherits the existing descriptor; SCM_RIGHTS must also pass fd use
// (checked by rights_import) and the receiving domain's raw socket policy.
static int inet_share_import(unsigned fd, unsigned kind, const char *sender,
                             const zx_handle_t parts[3]) {
    const unsigned types[] = {ZX_OBJ_TYPE_CHANNEL, ZX_OBJ_TYPE_EVENT, ZX_OBJ_TYPE_VMO};
    const zx_rights_t required[] = {ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_WAIT,
        ZX_RIGHT_DUPLICATE | ZX_RIGHT_WAIT, ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP |
        ZX_RIGHT_DUPLICATE};
    for (unsigned i = 0; i < 3; ++i) {
        zx_info_handle_basic_t b;
        if (zx_object_get_info(parts[i], ZX_INFO_HANDLE_BASIC, &b, sizeof b, NULL, NULL) ||
            b.type != types[i] || (b.rights & required[i]) != required[i])
            return -EINVAL;
    }
    struct event_state view;
    uint64_t bytes;
    if (zx_vmo_get_size(parts[2], &bytes) || bytes != 4096 ||
        zx_vmo_read(parts[2], &view, 0, sizeof view) || (atomic_load(&view.flags) & 3) != 2 ||
        !memchr(view.inet_owner, 0, sizeof view.inet_owner) || !view.inet_owner[0])
        return -EINVAL;
    uint64_t caps = INET_CAP_NET_RAW;
    if (sender) {
        if (strcmp(view.inet_owner, sender))
            return -EACCES;
        unsigned uid, gid;
        caps = guest_access_ids(1, &uid, &gid);
    }
    int rc = inet_open_check(view.inet_family, kind, caps);
    if (rc)
        return rc;
    rc = attach_event_state(fd, parts[2]);
    if (rc)
        return rc;
    struct guest_handle *h = &handles[fd];
    h->inet_ch = parts[0];
    h->event = parts[1];
    h->flags = atomic_load(&h->event_state->flags);
    h->kind = kind;
    h->timeout[0] = atomic_load(&h->event_state->inet_timeout[0]);
    h->timeout[1] = atomic_load(&h->event_state->inet_timeout[1]);
    inet_fd_fam[fd] = view.inet_family;
    strcpy(h->buffer_owner, view.inet_owner);
    fd_set_file(fd, &inet_socket_node);
    return 0;
}
