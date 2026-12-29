// Supervisor-owned eventfds, socketpairs and pipe ends cross the private fork channel.
// An inherited pipe retains its creator domain and its original direction.
// Keep both CLOEXEC ends until exec or explicit close. The peer is the
// creator at socketpair time, not the process holding the other end now.
struct fork_pair_fd {
    unsigned fd, flags, cloexec, passcred, sndbuf, rcvbuf, pipe_end, leader;
    unsigned event, semaphore, epoll, watches, memfd, netlink_kind, nl_port, kind, unix_netns;
    char buffer_owner[128];
    int64_t timeout[2];
    struct peer_info peer;
};
// A port is a consuming queue. All processes use the same port and shared
// registration VMO. The transferred VMO handle itself retains the description
// until the child installs it, even if the parent closes first.
static int snapshot_epoll(zx_handle_t channel, int fd) {
    unsigned desc = description(fd);
    if (!handles[desc].snapshot_leader)
        handles[desc].snapshot_leader = fd + 1;
    struct fork_pair_fd meta = {.fd = fd, .leader = handles[desc].snapshot_leader - 1, .epoll = 1,
                                .cloexec = handles[fd].cloexec, .flags = handles[desc].flags};
    if (meta.leader != (unsigned)fd)
        return zx_channel_write(channel, 0, &meta, sizeof meta, NULL, 0);
    int rc = epoll_prepare_snapshot(fd);
    if (rc) {
        static unsigned failures;
        if (failures++ < 16) {
            char line[96];
            snprintf(line, sizeof line, "FL_EPOLL_SNAPSHOT_FAIL fd=%d rc=%d\n", fd, rc);
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    zx_handle_t parts[2] = {0};
    if (zx_handle_duplicate(handles[fd].port, ZX_RIGHT_SAME_RIGHTS, &parts[0]) ||
        zx_handle_duplicate(handles[desc].epoll_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1])) {
        zx_handle_close_many(parts, 2);
        return -ENOMEM;
    }
    meta.watches = 2;
    return zx_channel_write(channel, 0, &meta, sizeof meta, parts, 2);
}
static int inherit_epoll(const struct fork_pair_fd *m, zx_handle_t *parts, unsigned n) {
    unsigned fd = m->fd;
    if (m->event || m->pipe_end || n != (m->leader == fd ? 2u : 0u))
        return -EINVAL;
    if (m->leader != fd) {
        if (m->leader >= fd || by_fd(m->leader) != &epoll_node ||
            description(m->leader) != m->leader)
            return -EINVAL;
        if (zx_handle_duplicate(handles[m->leader].port, ZX_RIGHT_SAME_RIGHTS, &handles[fd].port))
            return -ENOMEM;
        owner[fd] = owner[m->leader] = m->leader + 1;
        fd_set_file(fd, &epoll_node);
        handles[fd].cloexec = m->cloexec;
        handles[fd].flags = handles[m->leader].flags;
        if (fd < 3)
            redirected[fd] = 1;
        return 0;
    }
    handles[fd].port = parts[0];
    parts[0] = 0;
    int rc = epoll_map(fd, parts[1]);
    if (rc) {
        zx_handle_close(handles[fd].port);
        handles[fd].port = 0;
        return rc;
    }
    parts[1] = 0;
    fd_set_file(fd, &epoll_node);
    handles[fd].flags = m->flags;
    handles[fd].cloexec = m->cloexec;
    if (fd < 3)
        redirected[fd] = 1;
    return 0;
}
// NETLINK_KOBJECT_UEVENT has a single datagram receive queue per open
// description. Transfer it exactly once: rebinding in the child would create
// another hub subscription and lose queued packets. A dup2 alias may be the
// lowest-numbered FD, even when it does not own the parent's endpoint.
static int snapshot_netlink(zx_handle_t channel, unsigned fd, unsigned desc) {
    struct guest_handle *h = &handles[desc];
    if (!h->snapshot_leader)
        h->snapshot_leader = fd + 1;
    struct fork_pair_fd m = {
        .fd = fd, .leader = h->snapshot_leader - 1, .netlink_kind = h->kind,
        .nl_port = h->nl_port, .peer = h->peer, .cloexec = handles[fd].cloexec,
        .flags = file_status(fd), .passcred = h->passcred,
        .sndbuf = h->sndbuf, .rcvbuf = h->rcvbuf, .timeout = {h->timeout[0], h->timeout[1]},
    };
    if (m.leader != fd)
        return zx_channel_write(channel, 0, &m, sizeof m, NULL, 0);
    if (!h->datagram || (h->kind != 2 && h->kind != 3))
        return -EINVAL;
    // F_SETFL and socket labels must remain shared across processes.
    if (!h->event_state) {
        int rc = create_description_state(desc);
        if (rc)
            return rc;
    }
    zx_handle_t parts[2];
    int rc = zx_handle_duplicate(h->datagram, ZX_RIGHT_SAME_RIGHTS, &parts[0]);
    if (rc)
        return rc;
    rc = zx_handle_duplicate(h->event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1]);
    if (rc) {
        zx_handle_close(parts[0]);
        return rc;
    }
    return zx_channel_write(channel, 0, &m, sizeof m, parts, 2);
}
static int inherit_netlink(const struct fork_pair_fd *m, zx_handle_t *parts, unsigned n) {
    const unsigned fd = m->fd, lead = m->leader;
    if ((m->netlink_kind != 2 && m->netlink_kind != 3) || m->event || m->epoll ||
        m->memfd || m->pipe_end || m->peer.domain[sizeof m->peer.domain - 1] ||
        n != (fd == lead ? 2u : 0u))
        return -EINVAL;
    struct guest_handle *h = &handles[fd];
    if (lead == fd) {
        zx_info_socket_t info;
        uint64_t bytes;
        if (zx_object_get_info(parts[0], ZX_INFO_SOCKET, &info, sizeof info, NULL, NULL) ||
            !(info.options & ZX_SOCKET_DATAGRAM) ||
            zx_vmo_get_size(parts[1], &bytes) || bytes != 4096)
            return -EINVAL;
        if (zx_event_create(0, &h->event))
            return -ENOMEM;
        int rc = attach_event_state(fd, parts[1]);
        if (rc) {
            zx_handle_close(h->event);
            h->event = 0;
            return rc;
        }
        h->datagram = parts[0];
        h->netlink = 1;
        h->nl_port = m->nl_port;
        h->peer = m->peer;
        h->passcred = m->passcred;
        h->sndbuf = m->sndbuf;
        h->rcvbuf = m->rcvbuf;
        memcpy(h->timeout, m->timeout, sizeof h->timeout);
    } else {
        const struct guest_handle *l = &handles[lead];
        if (l->file != &socket_node || description(lead) != lead || !l->netlink ||
            !l->datagram || l->kind != m->netlink_kind || l->nl_port != m->nl_port)
            return -EINVAL;
        if (zx_handle_duplicate(l->event, ZX_RIGHT_SAME_RIGHTS, &h->event))
            return -ENOMEM;
        owner[fd] = owner[lead] = lead + 1;
    }
    h->kind = m->netlink_kind;
    h->flags = m->flags;
    h->cloexec = m->cloexec;
    fd_set_file(fd, &socket_node);
    if (fd < 3)
        redirected[fd] = 1;
    return 0;
}
// AF_INET/AF_INET6 sockets duplicate their per-fd channel and readiness event
// into the child; all aliases reference the same supervisor socket slot.
struct inet_fork_fd {
    unsigned fd, leader, flags, cloexec, magic, kind;
    uint64_t timeout[2];
};
static int snapshot_inet(zx_handle_t channel, unsigned fd) {
    unsigned desc = description(fd);
    struct guest_handle *h = &handles[desc];
    if (!h->snapshot_leader)
        h->snapshot_leader = fd + 1;
    struct inet_fork_fd m = {
        .fd = fd, .leader = h->snapshot_leader - 1, .flags = file_status(fd),
        .cloexec = handles[fd].cloexec, .magic = INET_FORK_MAGIC,
        .kind = handles[fd].kind,
        .timeout = {(uint64_t)inet_timeout_load(desc, 0), (uint64_t)inet_timeout_load(desc, 1)},
    };
    // Preserve the record size. Only the first descriptor needs a state VMO.
    zx_handle_t parts[3] = {0};
    int rc = inet_share_export(fd, parts);
    if (rc)
        return rc;
    if (m.leader != fd)
        zx_handle_close(parts[2]);
    return zx_channel_write(channel, 0, &m, sizeof m, parts, m.leader == fd ? 3 : 2);
}
static int inherit_inet(const struct inet_fork_fd *m, zx_handle_t *parts, unsigned n) {
    zx_info_handle_basic_t ci, ei;
    if (m->magic == INET_FORK_MAGIC && n == 3 && m->leader == m->fd &&
        m->fd < MAXFD && !handles[m->fd].file) {
        int rc = inet_share_import(m->fd, m->kind, NULL, parts);
        if (rc)
            return rc;
        if (m->fd < 3)
            redirected[m->fd] = 1;
        handles[m->fd].cloexec = m->cloexec;
        return 0;
    }
    if (m->magic != INET_FORK_MAGIC || n != 2 || m->fd >= MAXFD || m->leader > m->fd ||
        handles[m->fd].file ||
        zx_object_get_info(parts[0], ZX_INFO_HANDLE_BASIC, &ci, sizeof ci, NULL, NULL) ||
        ci.type != ZX_OBJ_TYPE_CHANNEL ||
        zx_object_get_info(parts[1], ZX_INFO_HANDLE_BASIC, &ei, sizeof ei, NULL, NULL) ||
        ei.type != ZX_OBJ_TYPE_EVENT)
        return -EINVAL;
    unsigned fd = m->fd;
    if (m->leader != fd) {
        if (m->leader >= MAXFD || handles[m->leader].file != &inet_socket_node ||
            description(m->leader) != m->leader)
            return -EINVAL;
        owner[fd] = owner[m->leader] = m->leader + 1;
    }
    if (fd < 3)
        redirected[fd] = 1;
    fd_set_file(fd, &inet_socket_node);
    inet_fd_fam[fd] = m->leader == fd ? 0 : inet_fd_fam[m->leader];
    if (m->leader != fd)
        strcpy(handles[fd].buffer_owner, handles[m->leader].buffer_owner);
    handles[fd].inet_ch = parts[0];
    handles[fd].event = parts[1];
    handles[fd].flags = m->flags;
    handles[fd].cloexec = m->cloexec;
    handles[fd].kind = m->kind;
    handles[fd].timeout[0] = (int64_t)m->timeout[0];
    handles[fd].timeout[1] = (int64_t)m->timeout[1];
    return 0;
}

// Generic AF_UNIX sockets (datagram, listener, non-paired stream) carry several
// optional Zircon handles that the legacy pair record does not describe.
#define UNIX_FORK_MAGIC 0x554e4644u
enum {
    UF_CONNECTED = 1u, UF_SPAWN_CONTROL = 2u, UF_DATAGRAM = 4u,
    UF_LISTENER = 8u, UF_PENDING = 16u, UF_EVENT_VMO = 32u
};
struct unix_fork_fd {
    unsigned magic, fd, leader, kind, flags, cloexec, mask;
    unsigned listening, spawn_side, connected_hilog, mode, uid, gid;
    unsigned passcred, sndbuf, rcvbuf, length, reserved;
    unsigned rd_shutdown, wr_shutdown, unix_netns;
    int64_t timeout[2];
    struct peer_info peer;
    char address[108];
    char buffer_owner[128];
};
static int snapshot_unix_sock(zx_handle_t channel, unsigned fd) {
    unsigned desc = description(fd);
    struct guest_handle *h = &handles[desc];
    if (!h->snapshot_leader)
        h->snapshot_leader = fd + 1;
    const zx_handle_t hv[6] = {
        handles[fd].connected, handles[fd].spawn_control, handles[fd].datagram,
        handles[fd].listener, handles[fd].pending, handles[fd].event_vmo,
    };
    unsigned mask = 0, parts_n = 0, listener_attach = 0;
    zx_handle_t parts[6] = {0};
    for (unsigned b = 0; b < 6; ++b) {
        if (!hv[b])
            continue;
        zx_handle_t copy = 0;
        int zrc = zx_handle_duplicate(hv[b], ZX_RIGHT_SAME_RIGHTS, &copy);
        if (zrc) {
            // Hub listener channel handles exclude DUPLICATE. The child attaches
            // its own channel to the same hub listener slot by canonical key so
            // both processes share the accept queue without moving parent handles.
            if (b == 3 && zrc == ZX_ERR_ACCESS_DENIED) {
                listener_attach = 1;
                continue;
            }
            static unsigned dupfails;
            if (dupfails++ < 8) {
                char msg[128];
                int n = snprintf(msg, sizeof msg, "FL_SOCK_DUP_FAIL fd=%u bit=%u zrc=%d\n",
                                 fd, b, zrc);
                if (n > 0)
                    zx_debug_write(msg, (size_t)n);
            }
            zx_handle_close_many(parts, parts_n);
            return zrc == ZX_ERR_NO_MEMORY ? -ENOMEM : -EBADF;
        }
        mask |= 1u << b;
        parts[parts_n++] = copy;
    }
    unsigned length = handles[fd].length;
    if (length > sizeof ((struct unix_fork_fd *)0)->address)
        length = sizeof ((struct unix_fork_fd *)0)->address;
    struct unix_fork_fd m = {
        .magic = UNIX_FORK_MAGIC, .fd = fd, .leader = h->snapshot_leader - 1,
        .kind = handles[fd].kind, .unix_netns = h->unix_netns, .flags = file_status(fd),
        .cloexec = handles[fd].cloexec, .mask = mask,
        .listening = handles[fd].listening, .reserved = listener_attach, .spawn_side = handles[fd].spawn_side,
        .connected_hilog = handles[fd].connected_hilog, .mode = handles[fd].mode,
        .uid = handles[fd].uid, .gid = handles[fd].gid, .passcred = handles[fd].passcred,
        .sndbuf = handles[fd].sndbuf, .rcvbuf = handles[fd].rcvbuf, .length = length,
        .rd_shutdown = handles[desc].rd_shutdown, .wr_shutdown = handles[desc].wr_shutdown,
        .timeout = {handles[fd].timeout[0], handles[fd].timeout[1]}, .peer = handles[fd].peer,
    };
    memcpy(m.address, handles[fd].address, length);
    memcpy(m.buffer_owner, handles[fd].buffer_owner, sizeof m.buffer_owner - 1);
    m.buffer_owner[sizeof m.buffer_owner - 1] = 0;
    return zx_channel_write(channel, 0, &m, sizeof m, parts, parts_n);
}
static int inherit_unix_sock(const struct unix_fork_fd *m, zx_handle_t *parts, unsigned n) {
    if (m->magic != UNIX_FORK_MAGIC || m->fd >= MAXFD || m->leader > m->fd ||
        (m->mask & ~(UF_CONNECTED | UF_SPAWN_CONTROL | UF_DATAGRAM | UF_LISTENER |
                     UF_PENDING | UF_EVENT_VMO)) ||
        (unsigned)__builtin_popcount(m->mask) != n || n > 6 || handles[m->fd].file ||
        (m->leader != m->fd && (m->leader >= MAXFD ||
         handles[m->leader].file != &socket_node || description(m->leader) != m->leader)))
        return -EINVAL;
    unsigned k = 0;
    for (unsigned b = 0; b < 6; ++b) {
        if (!(m->mask & (1u << b)))
            continue;
        zx_info_handle_basic_t info;
        if (zx_object_get_info(parts[k], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
            return -EINVAL;
        unsigned expected = b == 3 ? ZX_OBJ_TYPE_CHANNEL : b == 5 ? ZX_OBJ_TYPE_VMO : ZX_OBJ_TYPE_SOCKET;
        if (info.type != expected)
            return -EINVAL;
        ++k;
    }
    zx_handle_t ev = 0;
    if (zx_event_create(0, &ev))
        return -ENOMEM;
    unsigned fd = m->fd;
    if (m->mask & UF_EVENT_VMO) {
        unsigned vi = (unsigned)__builtin_popcount(m->mask & (UF_EVENT_VMO - 1));
        if (attach_event_state(fd, parts[vi])) {
            zx_handle_close(ev);
            return -12;
        }
        parts[vi] = 0;
    }
    fd_set_file(fd, &socket_node);
    handles[fd].event = ev;
    k = 0;
    for (unsigned b = 0; b < 6; ++b) {
        if (!(m->mask & (1u << b)))
            continue;
        zx_handle_t h = parts[k];
        if (b == 0) handles[fd].connected = h;
        else if (b == 1) handles[fd].spawn_control = h;
        else if (b == 2) handles[fd].datagram = h;
        else if (b == 3) handles[fd].listener = h;
        else if (b == 4) handles[fd].pending = h;
        parts[k] = 0;
        ++k;
    }
    if (m->leader != fd)
        owner[fd] = owner[m->leader] = m->leader + 1;
    if (fd < 3)
        redirected[fd] = 1;
    handles[fd].kind = m->kind;
    handles[fd].flags = m->flags;
    handles[fd].cloexec = m->cloexec;
    handles[fd].listening = m->listening;
    handles[fd].unix_netns = m->unix_netns;
    handles[fd].spawn_side = m->spawn_side;
    handles[fd].connected_hilog = m->connected_hilog;
    handles[fd].mode = m->mode;
    handles[fd].uid = m->uid;
    handles[fd].gid = m->gid;
    handles[fd].passcred = m->passcred;
    handles[fd].sndbuf = m->sndbuf;
    handles[fd].rcvbuf = m->rcvbuf;
    handles[fd].length = m->length <= sizeof handles[fd].address ? m->length : sizeof handles[fd].address;
    handles[fd].rd_shutdown = !!m->rd_shutdown;
    handles[fd].wr_shutdown = !!m->wr_shutdown;
    memcpy(handles[fd].address, m->address, handles[fd].length);
    handles[fd].peer = m->peer;
    handles[fd].timeout[0] = m->timeout[0];
    handles[fd].timeout[1] = m->timeout[1];
    memcpy(handles[fd].buffer_owner, m->buffer_owner, sizeof handles[fd].buffer_owner - 1);
    handles[fd].buffer_owner[sizeof handles[fd].buffer_owner - 1] = 0;
    if ((m->reserved & 1u) && handles[fd].listening && !handles[fd].listener) {
        char key[110], norm_path[512];
        int krc = unix_datagram_addr_key(m->unix_netns, (const unsigned char *)m->address, m->length, key, norm_path);
        zx_handle_t lh = krc ? 0 : hub_listener_attach(key);
        if (lh)
            handles[fd].listener = lh;
        else
            handles[fd].listening = 0;
    }
    if (handles[fd].event_state)
        atomic_store(&handles[fd].event_state->flags, m->flags);
    return 0;
}
int snapshot_socketpairs(zx_handle_t channel, unsigned *count) {
    *count = 0;
    FOR_OPEN_FD(int, fd, 0)
        handles[fd].snapshot_leader = 0;
    FOR_OPEN_FD(int, fd, 0) {
        int event = handles[fd].file == &event_node;
        struct guest_memfd *memfd = handles[fd].memfd;
        unsigned desc = description(fd);
        if (handles[fd].file == &inet_socket_node) {
            int rc = snapshot_inet(channel, fd);
            if (rc)
                return rc;
            ++*count;
            continue;
        }
        if (handles[fd].file == &socket_node && handles[desc].netlink) {
            int rc = snapshot_netlink(channel, fd, desc);
            if (rc)
                return rc;
            ++*count;
            continue;
        }
        if (handles[fd].file == &socket_node && !handles[fd].pipe_end &&
            !handles[fd].paired) {
            int rc = snapshot_unix_sock(channel, fd);
            if (rc)
                return rc;
            ++*count;
            continue;
        }
        if (!memfd && !event && !handles[fd].paired && !handles[fd].pipe_end)
            continue;
        if (!handles[desc].snapshot_leader)
            handles[desc].snapshot_leader = fd + 1;
        struct fork_pair_fd meta = {
            .fd = fd, .leader = handles[desc].snapshot_leader - 1, .pipe_end = handles[fd].pipe_end,
            .kind = handles[desc].kind, .unix_netns = handles[desc].unix_netns,
            .flags = file_status(fd), .cloexec = handles[fd].cloexec,
            .passcred = handles[desc].passcred, .sndbuf = handles[desc].sndbuf,
            .rcvbuf = handles[desc].rcvbuf, .peer = handles[fd].peer,
            .timeout = {handles[desc].timeout[0], handles[desc].timeout[1]},
        };
        if (memfd) {
            meta.memfd = 1;
            zx_handle_t parts[2];
            unsigned n = 0;
            if (meta.leader == meta.fd) {
                int rc = zx_handle_duplicate(memfd->data, ZX_RIGHT_SAME_RIGHTS, &parts[0]);
                if (rc)
                    return rc;
                rc = zx_handle_duplicate(memfd->metadata, ZX_RIGHT_SAME_RIGHTS, &parts[1]);
                if (rc) {
                    zx_handle_close(parts[0]);
                    return rc;
                }
                n = 2;
            }
            int rc = zx_channel_write(channel, 0, &meta, sizeof meta, parts, n);
            if (rc) {
                for (unsigned k = 0; k < n; ++k)
                    zx_handle_close(parts[k]);
                return rc;
            }
            ++*count;
            continue;
        }
        if (event) {
            meta.event = 1;
            meta.semaphore = handles[fd].kind & 1;
            meta.flags = atomic_load(&handles[desc].event_state->flags);
            zx_handle_t parts[2];
            int rc = zx_handle_duplicate(handles[fd].event, ZX_RIGHT_SAME_RIGHTS, &parts[0]);
            if (rc)
                return rc;
            if (meta.leader == meta.fd) {
                rc = zx_handle_duplicate(handles[desc].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1]);
                if (rc) {
                    zx_handle_close(parts[0]);
                    return rc;
                }
            }
            unsigned pn = meta.leader == meta.fd ? 2u : 1u;
            rc = zx_channel_write(channel, 0, &meta, sizeof meta, parts, pn);
            if (rc) {
                for (unsigned k = 0; k < pn; ++k)
                    zx_handle_close(parts[k]);
                return rc;
            }
            ++*count;
            continue;
        }
        zx_handle_t copy, parts[3] = {0};
        zx_rights_t rights = ZX_RIGHT_SAME_RIGHTS;
        strcpy(meta.buffer_owner, handles[fd].buffer_owner);
        if (meta.pipe_end) {
            rights = ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE | ZX_RIGHT_WAIT | ZX_RIGHT_INSPECT |
                     (meta.pipe_end == 1 ? ZX_RIGHT_READ : ZX_RIGHT_WRITE);
        }
        int rc = zx_handle_duplicate(handles[fd].connected, rights, &copy);
        if (rc)
            return rc;
        parts[0] = copy;
        unsigned part_count = 1, state = 1;
        if (!meta.pipe_end) {
            if (zx_handle_duplicate(handles[fd].spawn_control, ZX_RIGHT_SAME_RIGHTS, &parts[1])) {
                zx_handle_close(copy);
                return -ENOMEM;
            }
            part_count = state = 2;
        }
        if (meta.leader == meta.fd) {
            if (zx_handle_duplicate(handles[desc].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[state])) {
                zx_handle_close_many(parts, part_count);
                return -ENOMEM;
            }
            part_count = state + 1;
        }
        rc = zx_channel_write(channel, 0, &meta, sizeof meta, parts, part_count);
        if (rc) {
            for (unsigned k = 0; k < part_count; ++k)
                zx_handle_close(parts[k]);
            return rc;
        }
        ++*count;
    }
    FOR_OPEN_FD(int, fd, 0) {
        if (handles[fd].file != &epoll_node)
            continue;
        int rc = snapshot_epoll(channel, fd);
        if (rc)
            return rc;
        ++*count;
    }
    return 0;
}
static int inherit_event(const struct fork_pair_fd *m, zx_handle_t *parts, unsigned n) {
    unsigned fd = m->fd, lead = m->leader;
    zx_info_handle_basic_t info;
    if (n != (lead == fd ? 2u : 1u) || m->pipe_end || m->semaphore > 1 ||
        (m->flags & ~0xc00u) != 2 ||
        zx_object_get_info(parts[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_EVENT)
        return -22;
    if (lead == fd) {
        uint64_t size;
        if (zx_vmo_get_size(parts[1], &size) || size != 4096)
            return -22;
        int rc = attach_event_state(fd, parts[1]);
        if (rc)
            return rc;
    } else {
        zx_info_handle_basic_t other;
        if (handles[lead].file != &event_node || description(lead) != lead ||
            handles[lead].kind != m->semaphore ||
            zx_object_get_info(handles[lead].event, ZX_INFO_HANDLE_BASIC, &other,
                               sizeof other, NULL, NULL) || info.koid != other.koid)
            return -22;
        owner[fd] = owner[lead] = lead + 1;
    }
    if (fd < 3)
        redirected[fd] = 1;
    fd_set_file(fd, &event_node);
    handles[fd].kind = m->semaphore;
    handles[fd].event = parts[0];
    handles[fd].flags = m->flags;
    handles[fd].cloexec = m->cloexec;
    return 0;
}
int inherit_socketpairs(zx_handle_t channel, unsigned count) {
    if (count > MAXFD)
        return -22;
    while (count--) {
        union {
            struct fork_pair_fd meta;
            struct inet_fork_fd inet;
            struct unix_fork_fd unix;
        } u;
        zx_handle_t parts[8] = {0};
        uint32_t n, bytes;
        int rc = zx_channel_read(channel, 0, &u, parts, sizeof u, 8, &bytes, &n);
        if (rc)
            return rc;
        if (bytes == sizeof(struct unix_fork_fd) && u.unix.magic == UNIX_FORK_MAGIC) {
            rc = inherit_unix_sock(&u.unix, parts, n);
            zx_handle_close_many(parts, n);
            if (rc)
                return rc;
            continue;
        }
        if (bytes == sizeof(struct inet_fork_fd)) {
            rc = inherit_inet(&u.inet, parts, n);
            if (rc) {
                zx_handle_close_many(parts, n);
                return rc;
            }
            continue;
        }
        struct fork_pair_fd meta = u.meta;
        if (bytes == sizeof meta && meta.netlink_kind) {
            rc = meta.leader > meta.fd || meta.fd >= MAXFD || handles[meta.fd].file ?
                     -EINVAL : inherit_netlink(&meta, parts, n);
            if (rc) {
                zx_handle_close_many(parts, n);
                return rc;
            }
            continue;
        }
        if (bytes != sizeof meta || meta.leader > meta.fd || meta.fd >= MAXFD ||
            handles[meta.fd].file || meta.event > 1 || meta.epoll > 1 ||
            meta.memfd > 1 || (meta.memfd && (meta.event || meta.epoll || meta.pipe_end)) ||
            (meta.memfd ? n != (meta.fd == meta.leader ? 2u : 0u) :
             meta.epoll ? n != (meta.fd == meta.leader ? 2u : 0u) :
             !meta.event && n != (meta.pipe_end ? (meta.fd == meta.leader ? 2u : 1u) :
                                                   (meta.fd == meta.leader ? 3u : 2u)))) {
            zx_handle_close_many(parts, n);
            return -22;
        }
        if (meta.memfd) {
            if (meta.fd == meta.leader) {
                rc = memfd_bind(meta.fd, parts[0], parts[1], meta.cloexec, NULL, 0);
                if (rc) {
                    zx_handle_close_many(parts, n);
                    return rc;
                }
            } else {
                struct guest_memfd *m = handles[meta.leader].memfd;
                if (!m || description(meta.leader) != meta.leader)
                    return -EINVAL;
                memfd_attach(meta.fd, m, meta.cloexec);
                owner[meta.fd] = owner[meta.leader] = meta.leader + 1;
            }
            if (meta.fd < 3)
                redirected[meta.fd] = 1;
            continue;
        }
        if (meta.epoll) {
            rc = inherit_epoll(&meta, parts, n);
            zx_handle_close_many(parts, n);
            if (rc)
                return rc;
            continue;
        }
        if (meta.event) {
            rc = inherit_event(&meta, parts, n);
            if (rc) {
                zx_handle_close_many(parts, n);
                return rc;
            }
            continue;
        }
        zx_handle_t socket = parts[0];
        zx_info_handle_basic_t info, control;
        if (meta.pipe_end > 2 || meta.buffer_owner[127] ||
            (!meta.pipe_end && meta.kind != 1 && meta.kind != 2 && meta.kind != 5) ||
            (!meta.pipe_end &&
             (zx_object_get_info(parts[1], ZX_INFO_HANDLE_BASIC, &control, sizeof control, NULL, NULL) ||
              control.type != ZX_OBJ_TYPE_SOCKET)) ||
            zx_object_get_info(socket, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
            info.type != ZX_OBJ_TYPE_SOCKET ||
            (meta.pipe_end && ((meta.flags & 3) != meta.pipe_end - 1 ||
              (info.rights & (ZX_RIGHT_READ | ZX_RIGHT_WRITE)) !=
                  (meta.pipe_end == 1 ? ZX_RIGHT_READ : ZX_RIGHT_WRITE)))) {
            if (socket)
                zx_handle_close(socket);
            return -22;
        }
        unsigned fd = meta.fd;
        // Restored aliases must denote the same kernel endpoint. Never
        // attach a caller-provided description number to an unrelated FD.
        if (meta.leader != fd) {
            unsigned lead = meta.leader;
            zx_info_handle_basic_t other, other_control;
            if (handles[lead].file != &socket_node ||
                handles[lead].pipe_end != meta.pipe_end || description(lead) != lead ||
                (!meta.pipe_end &&
                 (zx_object_get_info(handles[lead].spawn_control, ZX_INFO_HANDLE_BASIC, &other_control,
                                    sizeof other_control, NULL, NULL) || other_control.koid != control.koid)) ||
                zx_object_get_info(handles[lead].connected, ZX_INFO_HANDLE_BASIC, &other,
                                   sizeof other, NULL, NULL) || other.koid != info.koid) {
                zx_handle_close(socket);
                return -22;
            }
        }
        rc = zx_event_create(0, &handles[fd].event);
        if (rc) {
            zx_handle_close(socket);
            return rc;
        }
        if (meta.leader == fd) {
            unsigned state = meta.pipe_end ? 1 : 2;
            rc = attach_event_state(fd, parts[state]);
            if (rc) {
                zx_handle_close(socket);
                zx_handle_close(handles[fd].event);
                handles[fd].event = 0;
                zx_handle_close(parts[state]);
                return rc;
            }
            parts[state] = 0;
        }
        if (fd < 3)
            redirected[fd] = 1;
        if (meta.leader != fd)
            owner[fd] = owner[meta.leader] = meta.leader + 1;
        handles[fd].connected = socket;
        handles[fd].spawn_control = parts[1];
        parts[1] = 0;
        fd_set_file(fd, &socket_node);
        handles[fd].kind = meta.kind;
        handles[fd].unix_netns = meta.unix_netns;
        handles[fd].paired = !meta.pipe_end;
        handles[fd].pipe_end = meta.pipe_end;
        strcpy(handles[fd].buffer_owner, meta.buffer_owner);
        handles[fd].peer = meta.peer;
        handles[fd].flags = meta.flags;
        handles[fd].cloexec = meta.cloexec;
        handles[fd].passcred = meta.passcred;
        handles[fd].sndbuf = meta.sndbuf;
        handles[fd].rcvbuf = meta.rcvbuf;
        memcpy(handles[fd].timeout, meta.timeout, sizeof meta.timeout);
    }
    return 0;
}

#ifdef FL_TEST_INODE_LIMIT
// The standalone VFS regression has no hub. Give it a real datagram
// endpoint; the fixture never exists in the commercial runner.
int test_uevent_endpoint(zx_handle_t *writer) {
    int fd = new_socket(3 | 0x800);
    if (fd < 0)
        return fd;
    struct guest_handle *h = &handles[fd];
    if (zx_socket_create(ZX_SOCKET_DATAGRAM, &h->datagram, writer)) {
        close_fd(fd);
        return -ENOMEM;
    }
    h->flags |= 2;
    h->netlink = 1;
    h->nl_port = 1004;
    strcpy(h->peer.domain, "u:r:ueventd:s0");
    return fd;
}
zx_handle_t test_uevent_queue(unsigned fd) {
    struct guest_handle *h = &handles[description(fd)];
    if (!h->netlink || h->kind != 3 || h->nl_port != 1004 ||
        strcmp(h->peer.domain, "u:r:ueventd:s0"))
        return 0;
    return h->datagram;
}
#endif
