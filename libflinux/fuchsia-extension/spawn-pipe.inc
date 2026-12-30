// SPDX-License-Identifier: GPL-2.0-only
// teecd retains its restricted pre-session handoff. Other AF_UNIX streams use
// typed, escrowed descriptions and never expose a supervisor handle or guest
// descriptor number as authorization.
#ifdef FL_TEE_SIM
static int rights_fd(const struct message *m) {
    struct { uint64_t len; int level, type; } c;
    if (m->controllen < sizeof c || m->controllen > 24)
        return -EINVAL;
    if (__arch_copy_from_user(&c, (void *)m->control, sizeof c))
        return -EFAULT;
    if (c.len != 20 || c.level != 1 || c.type != 1)
        return -EOPNOTSUPP;
    int fd;
    if (__arch_copy_from_user(&fd, (void *)(m->control + sizeof c), sizeof fd))
        return -EFAULT;
    return by_fd(fd) ? fd : -EBADF;
}
struct tc_rights {
    struct fl_tc_handoff shape;
    unsigned flags;
};
static int send_tc_rights(zx_handle_t channel, const struct message *m) {
    int fd = rights_fd(m);
    if (fd < 0)
        return fd;
    if (!channel || by_fd(fd) != &tc_node || guest_path_fd(fd) || !handles[fd].tc)
        return -EOPNOTSUPP;
    struct tc_rights info = {.flags = handles[description(fd)].flags & 0x803};
    int rc = fl_tc_export(&handles[fd].tc->session, &info.shape);
    if (rc)
        return rc;
    size_t written = 0;
    return zx_socket_write(channel, 0, &info, sizeof info, &written) || written != sizeof info ?
           -EPIPE : 0;
}
static int recv_tc_rights(zx_handle_t channel, struct message *m, size_t room, unsigned flags) {
    struct tc_rights info;
    size_t bytes = 0;
    int rc = zx_socket_read(channel, 0, &info, sizeof info, &bytes);
    if (rc == ZX_ERR_PEER_CLOSED || rc == ZX_ERR_SHOULD_WAIT)
        return 0;
    if (rc || bytes != sizeof info || (info.flags & ~0x803u) || (info.flags & 3) == 3)
        return -EIO;
    int fd = fd_find(3, 0);
    if (room < 20 || (unsigned)fd >= guest_nofile_limit() ||
        !security_fd_use(guest_domain(), "u:r:teecd:s0")) {
        m->flags |= 8;
        return 0;
    }
    rc = tc_install(fd, 0, &info.shape);
    if (rc)
        return rc;
    handles[fd].flags = info.flags;
    handles[fd].cloexec = !!(flags & 0x40000000u);
    fd_set_file(fd, &tc_node);
    uint32_t cmsg[6] = {20, 0, 1, 1, (unsigned)fd, 0};
    m->controllen = room < sizeof cmsg ? room : sizeof cmsg;
    if (copyout(m->control, cmsg, m->controllen) < 0) {
        close_fd(fd);
        return -EFAULT;
    }
    return fd;
}
#endif
static void spawn_drop(zx_handle_t *h) {
    if (*h)
        zx_handle_close(*h);
}

enum {
    RIGHTS_PIPE = 1, RIGHTS_STREAM, RIGHTS_EVENTFD, RIGHTS_MEMFD,
    RIGHTS_DMA, RIGHTS_ASHMEM, RIGHTS_EPOLL, RIGHTS_PIDFD, RIGHTS_UNIX, RIGHTS_FILE, RIGHTS_INET
};
#define RIGHTS_MAGIC 0x464c5254u
#define RIGHTS_MAX 253
struct rights_record {
    union {
        struct {
            int64_t timeout[2];
            unsigned unix_netns;
            struct peer_info peer;
            struct guest_pidfd_ref pidfd;
        };
        struct {
            uint64_t size;
            uint32_t mode, source, index, image;
        } regular;
    };
    char owner[128];
    unsigned magic, type, flags, kind, end;
    unsigned passcred, sndbuf, rcvbuf, handles;
};
struct rights_envelope {
    uint64_t size;
    unsigned magic, count;
    uint64_t ticket[RIGHTS_MAX];
};
struct stream_guard {
    int fd, writing, held;
};
static void stream_unlock(struct stream_guard *guard) {
    if (!guard->held)
        return;
    struct event_state *state = handles[description(guard->fd)].event_state;
    atomic_store_explicit(guard->writing ? &state->send_busy : &state->recv_busy,
                          0, memory_order_release);
    guard->held = 0;
}
static zx_koid_t stream_koid(zx_handle_t socket) {
    zx_info_handle_basic_t info;
    return zx_object_get_info(socket, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ?
           0 : info.koid;
}
static int stream_wait(int fd, zx_time_t deadline, int frame) {
    if (!deadline || zx_clock_get_monotonic() >= deadline)
        return -EAGAIN;
    zx_handle_t socket = handles[fd].connected, control = handles[fd].spawn_control;
    zx_koid_t koid = stream_koid(socket);
    if (!koid)
        return -EBADF;
    zx_handle_t pinned = 0;
    if (frame && zx_handle_duplicate(control, ZX_RIGHT_SAME_RIGHTS, &pinned))
        return -ENOMEM;
    zx_time_t until = zx_deadline_after(frame ? 10000000 : 50000);
    if (until > deadline)
        until = deadline;
    guest_wait_unlock();
    int rc = frame ? zx_object_wait_one(pinned, ZX_SOCKET_READABLE | ZX_SOCKET_PEER_CLOSED,
                                        until, NULL) : zx_nanosleep(until);
    guest_wait_lock();
    if (pinned)
        zx_handle_close(pinned);
    if (handles[fd].file != &socket_node || handles[fd].connected != socket ||
        handles[fd].spawn_control != control || stream_koid(socket) != koid)
        return -EBADF;
    if (rc && rc != ZX_ERR_TIMED_OUT && rc != ZX_ERR_SHOULD_WAIT)
        return -EPIPE;
    return 0;
}
static int stream_lock(struct stream_guard *guard, zx_time_t deadline) {
    for (;;) {
        struct event_state *state = handles[description(guard->fd)].event_state;
        if (!state)
            return 0;
        atomic_uint *busy = guard->writing ? &state->send_busy : &state->recv_busy;
        if (!atomic_exchange_explicit(busy, 1, memory_order_acquire)) {
            guard->held = 1;
            return 0;
        }
        int rc = stream_wait(guard->fd, deadline, 0);
        if (rc)
            return rc;
    }
}
static void drop_stream_guard(struct stream_guard *guard) {
    stream_unlock(guard);
}
static void rights_pending_close(void *pending) {
    free(pending);
}
static int rights_owner(int fd, char owner[128]) {
    const char *domain = handles[description(fd)].buffer_owner;
    if (!*domain)
        domain = guest_domain();
    if (!*domain || strlen(domain) >= 128)
        return -EACCES;
    strcpy(owner, domain);
    return 0;
}
#include "inet-shared.inc"
static int rights_stage_one(int socket, int fd, uint64_t *ticket) {
    const struct file *file = by_fd(fd);
    if (!file)
        return installed_linux_fd(fd) ? -EOPNOTSUPP : -EBADF;
    if (guest_path_fd(fd))
        return -EOPNOTSUPP;
    unsigned lead = description(fd);
    unsigned src = lead;
    if (file == &socket_node) {
        src = handles[fd].pipe_end || handles[fd].paired ? (unsigned)fd : lead;
        if (!handles[src].connected || (!handles[fd].pipe_end && !handles[src].spawn_control) ||
            handles[src].listener || handles[src].listening || handles[src].datagram)
            return -EOPNOTSUPP;
    } else if (file != &inet_socket_node && file != &event_node && !handles[fd].memfd && !ashmem_by_fd(fd) &&
               !dma_by_fd(fd) && file != &epoll_node && file != &pidfd_node &&
               !((file->mode >> 12) == 8 && !handles[fd].mount_file &&
                 (backing(file) || guest_rom_file(file)))) {
        return -EOPNOTSUPP;
    }
    struct rights_record r = {.magic = RIGHTS_MAGIC, .flags = file_status(fd)};
    int rc = rights_owner(fd, r.owner);
    if (rc)
        return rc;
    zx_handle_t parts[3] = {0};
    if (file == &inet_socket_node) {
        r.type = RIGHTS_INET;
        r.kind = handles[fd].kind;
        r.handles = 3;
        rc = inet_share_export(fd, parts);
        if (rc)
            return rc;
    } else if (file == &socket_node) {
        // Every socketpair uses a stream of data plus a datagram channel for
        // frame lengths and SCM_RIGHTS, including DGRAM and SEQPACKET pairs.
        // A connected pathname socket also uses both but is not a pair.
        if (handles[src].kind != 1 && handles[src].kind != 5 &&
            !(handles[src].paired && handles[src].kind == 2))
            return -EOPNOTSUPP;
        if (!handles[lead].event_state && (rc = create_description_state(lead)))
            return rc;
        atomic_store(&handles[lead].event_state->flags, r.flags);
        r.type = handles[fd].pipe_end ? RIGHTS_PIPE :
                 handles[src].paired ? RIGHTS_STREAM : RIGHTS_UNIX;
        r.end = handles[fd].pipe_end;
        r.kind = handles[src].kind;
        r.peer = handles[src].peer;
        r.passcred = handles[lead].passcred;
        r.sndbuf = handles[lead].sndbuf;
        r.rcvbuf = handles[lead].rcvbuf;
        r.unix_netns = handles[lead].unix_netns;
        memcpy(r.timeout, handles[lead].timeout, sizeof r.timeout);
        zx_rights_t rights = r.end ? ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE | ZX_RIGHT_WAIT |
            ZX_RIGHT_INSPECT | (r.end == 1 ? ZX_RIGHT_READ : ZX_RIGHT_WRITE) : ZX_RIGHT_SAME_RIGHTS;
        if (r.end) {
            if (zx_handle_duplicate(handles[src].connected, rights, &parts[0]) ||
                zx_handle_duplicate(handles[lead].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1]))
                rc = -ENOMEM;
            r.handles = 2;
        } else {
            if (zx_handle_duplicate(handles[src].connected, rights, &parts[0]) ||
                zx_handle_duplicate(handles[src].spawn_control, ZX_RIGHT_SAME_RIGHTS, &parts[1]) ||
                zx_handle_duplicate(handles[lead].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[2]))
                rc = -ENOMEM;
            r.handles = 3;
        }
    } else if (file == &event_node) {
        r.type = RIGHTS_EVENTFD;
        r.kind = handles[fd].kind;
        if (zx_handle_duplicate(handles[fd].event, ZX_RIGHT_SAME_RIGHTS, &parts[0]) ||
            zx_handle_duplicate(handles[lead].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1]))
            rc = -ENOMEM;
        r.handles = 2;
    } else if (handles[fd].memfd) {
        struct guest_memfd *m = handles[fd].memfd;
        r.type = RIGHTS_MEMFD;
        if (zx_handle_duplicate(m->data, ZX_RIGHT_SAME_RIGHTS, &parts[0]) ||
            zx_handle_duplicate(m->metadata, ZX_RIGHT_SAME_RIGHTS, &parts[1]))
            rc = -ENOMEM;
        r.handles = 2;
    } else if (ashmem_by_fd(fd)) {
        r.type = RIGHTS_ASHMEM;
        zx_handle_t pair[2] = {0};
        rc = ashmem_export(ashmem_by_fd(fd), pair);
        parts[0] = pair[0];
        parts[1] = pair[1];
        r.handles = 2;
    } else if (dma_by_fd(fd)) {
        struct fl_dma *d = dma_by_fd(fd);
        r.type = RIGHTS_DMA;
        r.flags = d->flags & 3;
        rc = fl_dma_export_pair(d, parts);
        r.handles = 2;
    } else if (file == &epoll_node) {
        r.type = RIGHTS_EPOLL;
        rc = epoll_prepare_export(fd);
        if (!rc && (zx_handle_duplicate(handles[fd].port, ZX_RIGHT_SAME_RIGHTS, &parts[0]) ||
                    zx_handle_duplicate(handles[lead].epoll_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1])))
            rc = -ENOMEM;
        r.handles = 2;
    } else if (file == &pidfd_node) {
        r.type = RIGHTS_PIDFD;
        r.pidfd = handles[fd].pidfd;
        if (!r.pidfd.generation || fl_session_generation(r.pidfd.target) != r.pidfd.generation)
            return -ESRCH;
        rc = zx_handle_duplicate(handles[fd].event, ZX_RIGHT_WAIT | ZX_RIGHT_DUPLICATE, &parts[0]) ?
             -ENOMEM : 0;
        if (!rc && !handles[lead].event_state)
            rc = create_description_state(lead);
        if (!rc && zx_handle_duplicate(handles[lead].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1]))
            rc = -ENOMEM;
        r.handles = 2;
    } else {
        // Use the same inode and shared open description as Binder. The helper
        // owns partial duplicates on failure, escrow takes both on success.
        struct binder_fd_metadata meta = {0};
        rc = binder_shared_export(fd, &meta, parts);
        if (rc)
            return rc;
        if (meta.kind != FL_BUFFER_FILE) {
            zx_handle_close_many(parts, 3);
            return -EOPNOTSUPP;
        }
        r.type = RIGHTS_FILE;
        r.flags = meta.flags;
        r.handles = 2;
        r.regular.size = meta.file_size;
        r.regular.mode = meta.file_mode;
        r.regular.source = meta.file_src;
        r.regular.index = meta.rom_index;
        r.regular.image = meta.rom_image;
    }
    if (rc) {
        zx_handle_close_many(parts, 3);
        return rc;
    }
    zx_handle_t writer, escrow;
    if (zx_channel_create(0, &writer, &escrow)) {
        zx_handle_close_many(parts, 3);
        return -ENOMEM;
    }
    rc = zx_channel_write(writer, 0, &r, sizeof r, parts, r.handles);
    zx_handle_close(writer);
    if (rc) {
        zx_handle_close(escrow);
        return -EPIPE;
    }
    if (r.type == RIGHTS_EPOLL) {
        int status = hub_stage_epoll(handles[socket].connected, escrow, handles[lead].epoll_vmo, ticket);
        return status;
    }
    *ticket = hub_stage(handles[socket].connected, escrow);
    return *ticket ? 0 : -EPIPE;
}
static void rights_abort(int socket, struct rights_envelope *pending) {
    for (unsigned i = 0; i < pending->count; ++i)
        hub_cancel(handles[socket].connected, pending->ticket[i]);
}
// Identify unsupported descriptor classes without exposing file names or payloads.
static void rights_unsupported_note(int socket, int fd, int type) {
    static _Atomic unsigned samples;
    unsigned n = atomic_fetch_add_explicit(&samples, 1, memory_order_relaxed);
    if (n >= 16)
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    const struct file *f = fd < 0 ? NULL : by_fd(fd);
    const char *kind = fd < 0 ? "cmsg" : !f || f == &linux_slot ? "linux" :
        guest_path_fd(fd) ? "path" : f == &inet_socket_node ? "inet" :
        f == &socket_node ? "unix" : "other";
    char line[136];
    int len = snprintf(line, sizeof line,
        "FL_RIGHTS_UNSUPPORTED pid=%u socket=%d type=%d fd=%d kind=%s mode=%o n=%u\n",
        pid, socket, type, fd, kind, f ? (unsigned)f->mode & 0170000u : 0u, n + 1);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
}

static struct rights_envelope *rights_prepare_send(int socket, const struct message *m, int *error) {
    *error = 0;
    struct rights_envelope *pending = calloc(1, sizeof *pending);
    if (!pending) {
        *error = -ENOMEM;
        return NULL;
    }
    pending->magic = RIGHTS_MAGIC;
    if (!m->controllen)
        return pending;
    if (!m->control || m->controllen > 65536) {
        rights_abort(socket, pending);
        free(pending);
        *error = -EINVAL;
        return NULL;
    }
    size_t offset = 0;
    while (offset + 16 <= m->controllen) {
        struct { uint64_t len; int level, type; } c;
        if (m->control > UINTPTR_MAX - offset ||
            __arch_copy_from_user(&c, (void *)(m->control + offset), sizeof c))
            goto fault;
        if (c.len < 16 || c.len > m->controllen - offset)
            goto invalid;
        size_t next = (offset + c.len + 7) & ~7UL;
        if (next < offset || next > m->controllen + 7)
            goto invalid;
        if (c.level == 1) {
            if (c.type != 1) {
                rights_unsupported_note(socket, -1, c.type);
                goto unsupported;
            }
            size_t bytes = c.len - 16;
            if (bytes % sizeof(int) || bytes / sizeof(int) > RIGHTS_MAX - pending->count)
                goto invalid;
            for (size_t i = 0; i < bytes / sizeof(int); ++i) {
                int fd;
                if (__arch_copy_from_user(&fd, (void *)(m->control + offset + 16 + i * 4), 4))
                    goto fault;
                int rc = rights_stage_one(socket, fd, &pending->ticket[pending->count]);
                if (rc) {
                    if (rc == -EOPNOTSUPP)
                        rights_unsupported_note(socket, fd, c.type);
                    rights_abort(socket, pending);
                    free(pending);
                    *error = rc;
                    return NULL;
                }
                ++pending->count;
            }
        }
        offset = next;
    }
    if (offset > m->controllen)
        offset = m->controllen;
    if (offset != m->controllen && m->controllen - offset >= 16)
        goto invalid;
    return pending;
fault:
    rights_abort(socket, pending);
    free(pending);
    *error = -EFAULT;
    return NULL;
invalid:
    rights_abort(socket, pending);
    free(pending);
    *error = -EINVAL;
    return NULL;
unsupported:
    rights_abort(socket, pending);
    free(pending);
    *error = -EOPNOTSUPP;
    return NULL;
}
static int rights_finish_send(int socket, zx_handle_t control,
                              struct rights_envelope *pending, size_t actual, int status) {
    if (!pending)
        return status ? status : -ENOMEM;
    if (status || !actual) {
        rights_abort(socket, pending);
        free(pending);
        return status;
    }
    pending->size = actual;
    size_t bytes = sizeof pending->size + sizeof pending->magic + sizeof pending->count +
                   pending->count * sizeof pending->ticket[0];
    size_t written = 0;
    int rc = zx_socket_write(control, 0, pending, bytes, &written);
    if (rc || written != bytes) {
        rights_abort(socket, pending);
        rc = -EPIPE;
    } else {
        rc = 0;
    }
    free(pending);
    return rc;
}
static uint64_t stream_remaining(int fd) {
    unsigned lead = description(fd);
    return handles[lead].event_state ? atomic_load(&handles[lead].event_state->remaining) :
                                      handles[lead].stream_left;
}
static void stream_set_remaining(int fd, uint64_t remaining) {
    unsigned lead = description(fd);
    if (handles[lead].event_state)
        atomic_store(&handles[lead].event_state->remaining, remaining);
    else
        handles[lead].stream_left = remaining;
}
static int rights_limit_read(struct stream_guard *guard, unsigned flags, size_t *size,
                             zx_time_t deadline) {
    int fd = guard->fd;
    for (;;) {
        unsigned lead = description(fd);
        if (flags & 2) {
            zx_info_handle_count_t info;
            if (handles[lead].event_vmo &&
                !zx_object_get_info(handles[lead].event_vmo, ZX_INFO_HANDLE_COUNT, &info, sizeof info, NULL, NULL) &&
                info.handle_count > 1)
                return -EOPNOTSUPP;
        }
        uint64_t remaining = stream_remaining(fd);
        if (remaining) {
            if (*size > remaining)
                *size = remaining;
            return 0;
        }
        struct rights_envelope *pending = handles[lead].rights_pending;
        if (!pending) {
            zx_handle_t control = handles[fd].spawn_control;
            if (!control)
                return -EOPNOTSUPP;
            zx_signals_t seen = 0;
            int rc = zx_object_wait_one(control, ZX_SOCKET_READABLE | ZX_SOCKET_PEER_CLOSED, 0, &seen);
            if (rc == ZX_ERR_TIMED_OUT || rc == ZX_ERR_SHOULD_WAIT) {
                zx_signals_t data = 0;
                if (!zx_object_wait_one(handles[fd].connected, ZX_SOCKET_PEER_WRITE_DISABLED |
                                        ZX_SOCKET_PEER_CLOSED | ZX_SOCKET_READABLE, 0, &data) &&
                    !(data & ZX_SOCKET_READABLE) &&
                    (data & (ZX_SOCKET_PEER_WRITE_DISABLED | ZX_SOCKET_PEER_CLOSED)))
                    return 0;
                if (!deadline)
                    return -EAGAIN;
                stream_unlock(guard);
                rc = stream_wait(fd, deadline, 1);
                if (rc)
                    return rc;
                rc = stream_lock(guard, deadline);
                if (rc)
                    return rc;
                continue;
            }
            if (rc)
                return -EPIPE;
            if (!(seen & ZX_SOCKET_READABLE))
                return 0; // peer closed with no pending frame; let the socket report EOF
            struct rights_envelope local;
            size_t bytes = 0;
            rc = zx_socket_read(control, 0, &local, sizeof local, &bytes);
            size_t header = sizeof local.size + sizeof local.magic + sizeof local.count;
            if (rc || local.magic != RIGHTS_MAGIC || local.count > RIGHTS_MAX ||
                bytes != header + local.count * sizeof local.ticket[0] || !local.size)
                return -EIO;
            pending = malloc(sizeof *pending);
            if (!pending)
                return -ENOMEM;
            memcpy(pending, &local, bytes);
            handles[lead].rights_pending = pending;
        }
        if ((flags & 2) && pending->count)
            return -EOPNOTSUPP;
        if (*size > pending->size)
            *size = pending->size;
        return 0;
    }
}
static int discard_ticket(int socket, uint64_t ticket) {
    zx_handle_t escrow = hub_claim(handles[socket].connected, ticket);
    if (!escrow)
        return -EIO;
    struct rights_record r;
    zx_handle_t parts[3];
    uint32_t bytes, count;
    int rc = zx_channel_read(escrow, 0, &r, parts, sizeof r, 3, &bytes, &count);
    zx_handle_close(escrow);
    if (rc || bytes != sizeof r || count != r.handles || count > 3) {
        if (!rc)
            zx_handle_close_many(parts, count);
        return -EIO;
    }
    if (r.type == RIGHTS_EPOLL && count == 2) {
        zx_info_handle_count_t info;
        if (!zx_object_get_info(parts[1], ZX_INFO_HANDLE_COUNT, &info, sizeof info, NULL, NULL) &&
            info.handle_count == 1)
            hub_watch_drop(parts[1]);
    }
    zx_handle_close_many(parts, count);
    return 0;
}
static int rights_import(const struct rights_record *r, zx_handle_t parts[3], unsigned flags) {
    if (r->magic != RIGHTS_MAGIC || !memchr(r->owner, 0, sizeof r->owner) ||
        !security_fd_use(guest_domain(), r->owner) || (r->flags & ~0x8c03u))
        return -EACCES;
    int fd = -1, rc = 0;
    switch (r->type) {
    case RIGHTS_INET:
        if (r->handles != 3 || (r->flags & 3) != 2)
            return -EINVAL;
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -EMFILE;
        rc = inet_share_import(fd, r->kind, r->owner, parts);
        if (rc)
            return rc;
        parts[0] = parts[1] = parts[2] = 0;
        break;
    case RIGHTS_PIPE:
    case RIGHTS_UNIX:
    case RIGHTS_STREAM: {
        int pipe = r->type == RIGHTS_PIPE;
        int pair = r->type == RIGHTS_STREAM;
        if (pipe) {
            if (r->handles != 2 || r->kind != 1 || !r->end || r->end > 2 ||
                (r->flags & 3) != r->end - 1)
                return -EINVAL;
        } else if (r->handles != 3 || r->end || (r->flags & 3) != 2 ||
                   (r->kind != 1 && r->kind != 5 && !(pair && r->kind == 2))) {
            return -EINVAL;
        }
        for (unsigned i = 0; i < r->handles; ++i) {
            zx_info_handle_basic_t basic;
            if (zx_object_get_info(parts[i], ZX_INFO_HANDLE_BASIC, &basic, sizeof basic, NULL, NULL) ||
                basic.type != (i + 1 == r->handles ? ZX_OBJ_TYPE_VMO : ZX_OBJ_TYPE_SOCKET))
                return -EINVAL;
        }
        fd = new_socket((int)r->kind | (r->flags & 0x800));
        if (fd < 0)
            return fd;
        handles[fd].connected = parts[0];
        parts[0] = 0;
        unsigned state = 1;
        if (!pipe) {
            handles[fd].spawn_control = parts[1];
            parts[1] = 0;
            state = 2;
        }
        rc = attach_event_state(fd, parts[state]);
        if (rc)
            break;
        parts[state] = 0;
        handles[fd].pipe_end = r->end;
        handles[fd].paired = pair;
        handles[fd].kind = r->kind;
        handles[fd].flags = r->flags;
        handles[fd].peer = r->peer;
        handles[fd].passcred = r->passcred;
        handles[fd].sndbuf = r->sndbuf;
        handles[fd].rcvbuf = r->rcvbuf;
        handles[fd].unix_netns = r->unix_netns;
        memcpy(handles[fd].timeout, r->timeout, sizeof r->timeout);
        strcpy(handles[fd].buffer_owner, r->owner);
        atomic_store(&handles[fd].event_state->flags, r->flags);
        parts[0] = parts[1] = parts[2] = 0;
        break;
    }
    case RIGHTS_EVENTFD: {
        zx_info_handle_basic_t basic;
        if (r->handles != 2 || (r->flags & ~0xc00u) != 2 || r->kind > 1 ||
            zx_object_get_info(parts[0], ZX_INFO_HANDLE_BASIC, &basic, sizeof basic, NULL, NULL) ||
            basic.type != ZX_OBJ_TYPE_EVENT)
            return -EINVAL;
        fd = new_socket(1);
        if (fd < 0)
            return fd;
        zx_handle_close(handles[fd].event);
        handles[fd].event = parts[0];
        parts[0] = 0;
        rc = attach_event_state(fd, parts[1]);
        if (!rc) {
            parts[1] = 0;
            handles[fd].kind = r->kind;
            handles[fd].flags = r->flags;
            strcpy(handles[fd].buffer_owner, r->owner);
            fd_set_file(fd, &event_node);
        }
        break;
    }
    case RIGHTS_FILE: {
        if (r->handles != 2 || r->flags > 2 || (r->regular.mode >> 12) != 8 ||
            (r->regular.source != 1 && r->regular.source != 2) ||
            (r->regular.source == 2 && r->flags))
            return -EINVAL;
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -EMFILE;
        struct binder_fd_metadata meta = {
            .kind = FL_BUFFER_FILE, .flags = r->flags,
            .file_size = r->regular.size, .file_mode = r->regular.mode,
            .file_src = r->regular.source, .rom_index = r->regular.index,
            .rom_image = r->regular.image, .rom_size = r->regular.size
        };
        strcpy(meta.owner, r->owner);
        rc = binder_shared_import(fd, &meta, parts);
        if (rc < 0)
            return rc;
        parts[0] = parts[1] = 0;
        rc = 0;
        break;
    }
    case RIGHTS_MEMFD:
        if (r->handles != 2)
            return -EINVAL;
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -EMFILE;
        rc = memfd_bind(fd, parts[0], parts[1], 0, NULL, 0);
        if (!rc)
            parts[0] = parts[1] = 0;
        break;
    case RIGHTS_ASHMEM:
        if (r->handles != 2)
            return -EINVAL;
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -EMFILE;
        rc = ashmem_import(&handles[fd].ash, parts[0], parts[1]);
        if (!rc) {
            parts[0] = parts[1] = 0;
            fd_set_file(fd, &ashmem_node);
            handles[fd].flags = r->flags;
            strcpy(handles[fd].buffer_owner, r->owner);
        }
        break;
    case RIGHTS_DMA:
        if (r->handles != 2)
            return -EINVAL;
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -EMFILE;
        rc = fl_dma_import_pair(&handles[fd].dma, (struct dma_buf *)&handles[fd].dma,
                                parts, r->flags | 0x80000);
        if (!rc) {
            parts[0] = parts[1] = 0;
            install_dma(fd, r->owner);
        }
        break;
    case RIGHTS_EPOLL:
        if (r->handles != 2)
            return -EINVAL;
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -EMFILE;
        handles[fd].port = parts[0];
        parts[0] = 0;
        rc = epoll_map(fd, parts[1]);
        if (!rc) {
            parts[1] = 0;
            handles[fd].flags = 2;
            fd_set_file(fd, &epoll_node);
        } else {
            zx_handle_close(handles[fd].port);
            handles[fd].port = 0;
        }
        break;
    case RIGHTS_PIDFD: {
        zx_info_handle_basic_t info;
        if (r->handles != 2 || !r->pidfd.generation ||
            fl_session_generation(r->pidfd.target) != r->pidfd.generation ||
            zx_object_get_info(parts[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
            info.type != ZX_OBJ_TYPE_PROCESS)
            return -ESRCH;
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -EMFILE;
        handles[fd].event = parts[0];
        parts[0] = 0;
        rc = attach_event_state(fd, parts[1]);
        if (rc) {
            zx_handle_close(handles[fd].event);
            handles[fd].event = 0;
            return rc;
        }
        parts[1] = 0;
        handles[fd].pidfd = r->pidfd;
        handles[fd].flags = r->flags;
        fd_set_file(fd, &pidfd_node);
        break;
    }
    default:
        return -EOPNOTSUPP;
    }
    if (rc) {
        if (fd >= 0 && handles[fd].file)
            close_fd(fd);
        return rc;
    }
    handles[fd].cloexec = !!(flags & 0x40000000u);
    return fd;
}
static int rights_receive(int socket, struct message *m, size_t room, unsigned flags,
                          struct rights_envelope *pending) {
    unsigned fit = 0;
    if (room > 16)
        fit = (room - 16) / 4;
    if (fit > pending->count)
        fit = pending->count;
    int installed[RIGHTS_MAX];
    unsigned n = 0, processed = 0;
    int rc = 0;
    for (unsigned i = 0; i < pending->count; ++i) {
        processed = i + 1;
        if (i >= fit) {
            rc = discard_ticket(socket, pending->ticket[i]);
            if (rc)
                break;
            m->flags |= 8;
            continue;
        }
        zx_handle_t escrow = hub_claim(handles[socket].connected, pending->ticket[i]);
        if (!escrow) {
            rc = -EIO;
            break;
        }
        struct rights_record r;
        zx_handle_t parts[3] = {0};
        uint32_t bytes, count;
        int status = zx_channel_read(escrow, 0, &r, parts, sizeof r, 3, &bytes, &count);
        zx_handle_close(escrow);
        if (status || bytes != sizeof r || count != r.handles || count > 3) {
            if (!status)
                zx_handle_close_many(parts, count);
            rc = -EIO;
            break;
        }
        int fd = rights_import(&r, parts, flags);
        if (fd < 0 && r.type == RIGHTS_EPOLL && parts[1]) {
            zx_info_handle_count_t info;
            if (!zx_object_get_info(parts[1], ZX_INFO_HANDLE_COUNT, &info, sizeof info, NULL, NULL) &&
                info.handle_count == 1)
                hub_watch_drop(parts[1]);
        }
        zx_handle_close_many(parts, 3);
        if (fd < 0) {
            /* Linux scm_detach_fds stops at the first rejected file.
             * Deliver the payload and prefix, discard the remaining tickets. */
            fit = n;
            continue;
        }
        installed[n++] = fd;
    }
    if (!rc && fit && pending->count) {
        struct {
            uint64_t len;
            int level, type;
            int fd[RIGHTS_MAX];
        } c = {.len = 16 + fit * 4, .level = 1, .type = 1};
        for (unsigned i = 0; i < fit; ++i)
            c.fd[i] = installed[i];
        size_t bytes = (16 + fit * 4 + 7) & ~7UL;
        m->controllen = room < bytes ? room : bytes;
        if (copyout(m->control, &c, m->controllen) < 0)
            rc = -EFAULT;
    } else {
        m->controllen = 0;
    }
    if (rc) {
        while (n)
            close_fd(installed[--n]);
        for (unsigned i = processed; i < pending->count; ++i)
            discard_ticket(socket, pending->ticket[i]);
        m->controllen = 0;
        return rc;
    }
    if (fit < pending->count)
        m->flags |= 8;
    return 0;
}
static int rights_finish_read(int socket, struct message *m, size_t room, unsigned flags,
                              size_t actual, int message, int peek) {
    unsigned lead = description(socket);
    uint64_t remaining = stream_remaining(socket);
    if (remaining) {
        if (!peek)
            stream_set_remaining(socket, remaining - actual);
        return 0;
    }
    struct rights_envelope *pending = handles[lead].rights_pending;
    if (!pending)
        return -EIO;
    if (peek)
        return 0;
    handles[lead].rights_pending = NULL;
    if (actual < pending->size)
        stream_set_remaining(socket, pending->size - actual);
    int rc = 0;
    if (message)
        rc = rights_receive(socket, m, room, flags, pending);
    else
        for (unsigned i = 0; i < pending->count && !rc; ++i)
            rc = discard_ticket(socket, pending->ticket[i]);
    free(pending);
    return rc;
}
static void rights_revoke_message(const struct message *m) {
    if (m->controllen < 20)
        return;
    struct { uint64_t len; int level, type; } c;
    if (__arch_copy_from_user(&c, (void *)m->control, sizeof c) ||
        c.len < 20 || c.len > m->controllen || c.level != 1 || c.type != 1)
        return;
    unsigned count = (c.len - 16) / 4;
    for (unsigned i = 0; i < count; ++i) {
        int fd;
        if (!__arch_copy_from_user(&fd, (void *)(m->control + 16 + i * 4), 4) && by_fd(fd))
            close_fd(fd);
    }
}

// A complete MSG_APP_SPAWN may carry a single TLV_ACCESS_TOKEN_INFO.
// Classify only the ABI shape. This is diagnostic, never an authorization
// source. Do not retain identifiers or read names, attributes or payloads.
static const char *spawn_request_class(const char *bytes, size_t size) {
    uint32_t header[3];
    if (size < 276)
        return NULL;
    memcpy(header, bytes, sizeof header);
    if (header[0] != 0xef201234 || header[1])
        return NULL;
    if (header[2] != size)
        return "partial";
    const char *kind = NULL;
    for (size_t off = 276; off < size;) {
        uint16_t tlv[2];
        if (size - off < sizeof tlv)
            return "layout";
        memcpy(tlv, bytes + off, sizeof tlv);
        if (tlv[0] < sizeof tlv || tlv[0] > size - off || tlv[0] % 4)
            return "layout";
        if (tlv[1] == 5) {
            if (kind || tlv[0] != 12)
                return "layout";
            uint32_t token;
            memcpy(&token, bytes + off + 4, sizeof token);
            kind = !token ? "empty" : ((token >> 27) & 3) ? "nonhap" : "hap";
        }
        off += tlv[0];
    }
    return kind ? kind : "absent";
}
static const char *spawn_system_name(const char *name, size_t size) {
    static const struct { const char *name, *label; } known[] = {
        {"com.ohos.sceneboard", "scene"}, {"com.ohos.launcher", "launcher"},
        {"com.huawei.hmos.hwstartupguide", "guide"}, {"com.huawei.hmsapp.adminprovisioning", "provision"}
    };
    for (unsigned i = 0; i < sizeof known / sizeof *known; ++i) {
        size_t len = strlen(known[i].name) + 1;
        if (size >= len && !memcmp(name, known[i].name, len))
            return known[i].label;
    }
    return "other";
}
static const char *spawn_target(const char *bytes, size_t size, const char **user,
                                const char **instance) {
    *user = *instance = "unknown";
    const char *target = NULL;
    if (size < 276)
        return "other";
    for (size_t off = 276; size - off >= 4;) {
        uint16_t tlv[2];
        memcpy(tlv, bytes + off, sizeof tlv);
        if (tlv[0] < 4 || tlv[0] > size - off || tlv[0] % 4)
            return "other";
        if (!tlv[1] && tlv[0] > 8) {
            uint32_t index;
            memcpy(&index, bytes + off + 4, sizeof index);
            *instance = index ? "other" : "default";
            target = spawn_system_name(bytes + off + 8, tlv[0] - 8);
        } else if (tlv[1] == 2 && tlv[0] == 336) {
            uint32_t uid;
            memcpy(&uid, bytes + off + 4, sizeof uid);
            *user = uid / 200000 == 100 ? "main" : uid < 200000 ? "system" : "other";
        }
        off += tlv[0];
    }
    return target ? target : spawn_system_name(bytes + 20, 256);
}

// Ordinary file and directory descriptors live in the per-process fd table,
// which fork rebuilds from a fresh VMO. socketpair/pipe/pty/mountns snapshots do
// not carry them. Transfer ROM-backed regular files/dirs by verified image
// lookup and workspace regular files by shared inode VMO so pre-exec dup3 and
// non-cloexec descriptors behave like Linux fork. Types with opaque supervisor
// pointers (liblinux linux_slot, etc.) are never aliased across processes.
#include "sandbox-bind-preexec.h"

enum { SB_FK_DIR = 1, SB_FK_WSFILE = 2, SB_FK_ROMFILE = 3, SB_FK_DEV = 4, SB_FK_FIFO = 5 };
#ifdef SB_HAS_FIFO
int fl_fifo_is_node(const struct file *);
static int fifo_fork_pin(unsigned fd);
#else
static int fl_fifo_is_node(const struct file *f) { (void)f; return 0; }
#endif
#define SB_FORK_FD_MAGIC 0x53424644u
struct sb_fork_fd_rec {
    uint32_t magic, fd, leader, kind, flags, cloexec, mode;
    uint64_t pos, size;
    uint32_t uid, gid, reserved[2];
    char path[512];
    char owner[128];
};

#ifdef SB_HAS_FIFO
static int fifo_fork_take(const struct sb_fork_fd_rec *rec, zx_handle_t vmo);
#endif
static void sb_fd_skip_sample(unsigned fd, unsigned type, const char *path) {
    static unsigned samples;
    unsigned n = ++samples;
    if (n > 32 && (n & (n - 1)))
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[192];
    int w = snprintf(line, sizeof line, "FL_FD_FORK_SKIP pid=%u fd=%u type=%u samples=%u path=%.100s\n",
                     pid, fd, type, samples, path && *path ? path : "-");
    if (w > 0)
        zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
}

int sb_snapshot_extra_fds(zx_handle_t channel, unsigned *count) {
    if (!count)
        return -22;
    *count = 0;
    FOR_OPEN_FD(int, fd, 0) {
        const struct file *f = handles[fd].file;
        if (!f || f == &linux_slot || handles[fd].memfd)
            continue;
        if (f == &socket_node || f == &inet_socket_node || f == &event_node || f == &epoll_node)
            continue;
        if (pty_node_is(f) || proc_mount_node(f))
            continue;
        unsigned type = f->mode >> 12;
        uint32_t kind = 0;
        if (type == 4)
            kind = SB_FK_DIR;
        else if (type == 2)
            kind = SB_FK_DEV;
        else if (type == 8) {
            if (param_index(f) >= 0 && backing(f))
                kind = SB_FK_WSFILE;
            else if (guest_rom_file(f))
                kind = SB_FK_ROMFILE;
        }
        else if (type == 1 && fl_fifo_is_node(f))
            kind = SB_FK_FIFO;
        if (!kind || !f->path || (f->path[0] != '/' && !(kind == SB_FK_FIFO && !*f->path)) || strlen(f->path) >= 512) {
            sb_fd_skip_sample(fd, type, f->path);
            continue;
        }
        unsigned lead = description(fd);
        if (lead >= (unsigned)MAXFD || lead > (unsigned)fd || handles[lead].file != f)
            lead = fd;
        if (kind == SB_FK_FIFO && lead == (unsigned)fd && owner[fd]) {
            // dup2 may put an alias before the original description.
            for (int i = 0; i < fd; ++i)
                if (handles[i].file == f && description(i) == description(fd)) {
                    lead = i;
                    break;
                }
        }
        struct sb_fork_fd_rec rec = {0};
        memset(&rec, 0, sizeof rec);
        rec.magic = SB_FORK_FD_MAGIC;
        rec.fd = (unsigned)fd;
        rec.leader = lead;
        rec.kind = kind;
        rec.flags = file_status(fd);
        rec.cloexec = handles[fd].cloexec ? 1u : 0u;
        rec.mode = f->mode;
        rec.pos = handles[lead].pos;
        rec.size = f->size;
        rec.uid = handles[lead].uid;
        rec.gid = handles[lead].gid;
        int pi = param_index(f);
        if (pi >= 0) {
            rec.uid = params[pi].uid;
            rec.gid = params[pi].gid;
        }
        strcpy(rec.path, f->path);
        if (memchr(handles[lead].buffer_owner, 0, sizeof rec.owner))
            strcpy(rec.owner, handles[lead].buffer_owner);

        zx_handle_t parts[1] = {0};
        uint32_t np = 0;
#ifdef SB_HAS_FIFO
        if (kind == SB_FK_FIFO && lead == (unsigned)fd) {
            if (pi < 0 || !params[pi].vmo) return -EBADF;
            int err = fifo_fork_pin(fd);
            if (err) return err;
            if (zx_handle_duplicate(params[pi].vmo, ZX_RIGHT_SAME_RIGHTS, &parts[0]))
                return -ENOMEM;
            np = 1;
        }
#endif
        if (kind == SB_FK_WSFILE && lead == (unsigned)fd) {
            zx_handle_t vmo = backing(f);
            if (!vmo || zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &parts[0])) {
                sb_fd_skip_sample(fd, type, f->path);
                continue;
            }
            np = 1;
        }
        int zrc = zx_channel_write(channel, 0, &rec, sizeof rec, parts, np);
        if (zrc)
            return zrc == ZX_ERR_NO_MEMORY ? -ENOMEM : zrc == ZX_ERR_ACCESS_DENIED ? -EACCES : -EIO;
        ++*count;
    }
    return 0;
}

static void sb_extra_fd_trace_miss(uint32_t kind, uint32_t fd, const char *path) {
    static unsigned misses;
    unsigned n = ++misses;
    if (n > 16 && (n & (n - 1)))
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[200];
    int w = snprintf(line, sizeof line, "FL_FD_INHERIT_MISS pid=%u fd=%u kind=%u n=%u path=%.110s\n",
                     pid, fd, kind, n, path ? path : "-");
    if (w > 0)
        zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
}

int sb_inherit_extra_fds(zx_handle_t channel, unsigned count) {
    if (count > MAXFD)
        return -22;
    while (count--) {
        struct sb_fork_fd_rec rec = {0};
        zx_handle_t parts[2] = {0, 0};
        uint32_t n = 0, bytes = 0;
        int rc = zx_channel_read(channel, 0, &rec, parts, sizeof rec, 2, &bytes, &n);
        if (rc)
            return rc;
        uint32_t want_np = (rec.kind == SB_FK_WSFILE || rec.kind == SB_FK_FIFO) && rec.leader == rec.fd ? 1u : 0u;
        if (n > 2 || bytes != sizeof rec || rec.magic != SB_FORK_FD_MAGIC ||
            rec.fd >= MAXFD || rec.leader > rec.fd || rec.leader >= MAXFD ||
            handles[rec.fd].file || rec.path[511] || (rec.path[0] != '/' && !(rec.kind == SB_FK_FIFO && !rec.path[0])) ||
            !memchr(rec.path, 0, sizeof rec.path) || !memchr(rec.owner, 0, sizeof rec.owner) ||
            (rec.kind != SB_FK_DIR && rec.kind != SB_FK_WSFILE && rec.kind != SB_FK_ROMFILE &&
             rec.kind != SB_FK_DEV && rec.kind != SB_FK_FIFO) ||
            n != want_np || (rec.leader != rec.fd && n != 0)) {
            if (n <= 2)
                zx_handle_close_many(parts, n);
            return -22;
        }
        if (rec.kind == SB_FK_FIFO) {
#ifdef SB_HAS_FIFO
            int err = fifo_fork_take(&rec, parts[0]);
            if (err) return err;
#else
            if (n) zx_handle_close_many(parts, n);
            return -22;
#endif
            continue;
        }
        const struct file *node = NULL;
        struct file *wf = NULL;
        int fail = 0;
        if (rec.kind == SB_FK_ROMFILE) {
            node = lookup(rec.path);
            if (!node || (node->mode >> 12) != 8 || node->size != rec.size)
                fail = 1;
        } else if (rec.kind == SB_FK_DEV) {
            node = lookup(rec.path);
            if (!node || (node->mode >> 12) != 2)
                fail = 1;
        } else if (rec.kind == SB_FK_DIR) {
            node = workspace(rec.path, 0);
            if (!node)
                node = lookup(rec.path);
            if (!node && storage_tree(rec.path))
                node = import_dir(rec.path);
            if (!node && storage_tree(rec.path)) {
                wf = workspace(rec.path, 1);
                if (wf) {
                    wf->mode = 0040000u | (rec.mode & 07777u);
                    int pi = param_index(wf);
                    if (pi >= 0) {
                        params[pi].uid = rec.uid;
                        params[pi].gid = rec.gid;
                    }
                    (void)workspace_created(wf);
                    node = wf;
                }
            }
            if (!node || (node->mode >> 12) != 4)
                fail = 1;
        } else if (rec.kind == SB_FK_WSFILE) {
            if (rec.leader != rec.fd && handles[rec.leader].file &&
                (handles[rec.leader].file->mode >> 12) == 8 &&
                param_index(handles[rec.leader].file) >= 0) {
                node = handles[rec.leader].file;
            } else {
                wf = workspace(rec.path, 0);
                int existed = wf != NULL;
                if (!wf)
                    wf = workspace(rec.path, 1);
                if (!wf) {
                    fail = 1;
                } else if (parts[0] && !existed) {
                    int pi = param_index(wf);
                    if (pi >= 0) {
                        zx_handle_close(params[pi].vmo);
                        params[pi].vmo = parts[0];
                        parts[0] = 0;
                        params[pi].uid = rec.uid;
                        params[pi].gid = rec.gid;
                    }
                    wf->data = NULL;
                    wf->mode = 0100000u | (rec.mode & 07777u);
                    workspace_size(wf, rec.size);
                    node = wf;
                } else {
                    wf->mode = 0100000u | (rec.mode & 07777u);
                    node = wf;
                }
            }
        }
        if (fail || !node) {
            zx_handle_close_many(parts, 2);
            sb_extra_fd_trace_miss(rec.kind, rec.fd, rec.path);
            continue;
        }
        if (parts[0])
            zx_handle_close(parts[0]);
        parts[0] = 0;
        fd_set_file(rec.fd, node);
        handles[rec.fd].flags = rec.flags;
        handles[rec.fd].cloexec = rec.cloexec;
        handles[rec.fd].pos = rec.pos;
        strcpy(handles[rec.fd].buffer_owner, rec.owner);
        if (rec.leader != rec.fd && handles[rec.leader].file == node) {
            owner[rec.fd] = owner[rec.leader] = rec.leader + 1;
            handles[rec.leader].pos = rec.pos;
        }
    }
    return 0;
}
