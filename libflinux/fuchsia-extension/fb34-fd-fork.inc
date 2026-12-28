// SPDX-License-Identifier: GPL-2.0-only
// Anonymous open descriptions with real cross-runner objects. This file is
// included by socketpair.inc, after all timer/signal/pidfd/BPF/debug helpers.
// Unsupported local-only objects remain absent; no empty lookalike is installed.

#define FB34_FD_MAGIC 0x46334434u // "F3D4"
enum fb34_fd_kind {
    FB34_FD_TIMER = 1,
    FB34_FD_SIGNAL = 2,
    FB34_FD_PIDFD = 3,
    FB34_FD_BPF = 4,
    FB34_FD_TRACE_MARKER = 5,
    FB34_FD_QOS = 6,
};

struct fb34_fork_fd {
    uint32_t magic, kind, fd, leader, flags, cloexec, clock, bpf_kind;
    uint64_t koid, obj_id;
    struct guest_pidfd_ref pidfd;
    uint32_t reserved[4];
    struct dp_trace_marker_fork marker;
};

struct fb34_bpf_sent {
    struct fb34_bpf_sent *next;
    uint64_t obj_id;
    uint32_t kind;
};

static void fb34_bpf_sent_drop(struct fb34_bpf_sent *sent) {
    while (sent) {
        struct fb34_bpf_sent *next = sent->next;
        bpf_send_release(sent->kind, sent->obj_id);
        free(sent);
        sent = next;
    }
}

static int fb34_qos_node(const struct file *file) {
#ifdef FL_CORE_IMAGES
    return file == &qos_node;
#else
    (void)file;
    return 0;
#endif
}

static unsigned fb34_kind(const struct file *file) {
    if (file == &timer_node)
        return FB34_FD_TIMER;
    if (file == &signal_node)
        return FB34_FD_SIGNAL;
    if (file == &pidfd_node)
        return FB34_FD_PIDFD;
    if (bpf_node_is(file)) {
        const bpf_open_t *o = (const bpf_open_t *)file;
        return o->kind == BPF_OPEN_MAP || o->kind == BPF_OPEN_PROG ? FB34_FD_BPF : 0;
    }
    if (debug_pseudo_trace_marker_is(file))
        return FB34_FD_TRACE_MARKER;
    if (fb34_qos_node(file))
        return FB34_FD_QOS;
    return 0;
}

static int fb34_snapshot_one(zx_handle_t channel, unsigned fd,
                             struct fb34_bpf_sent **sent) {
    const struct file *file = handles[fd].file;
    unsigned kind = fb34_kind(file);
    if (!kind)
        return 0;
    unsigned desc = description(fd);
    if (desc >= MAXFD || desc > fd || handles[desc].file != file)
        desc = fd;
    if (!handles[desc].snapshot_leader)
        handles[desc].snapshot_leader = fd + 1;
    unsigned lead = handles[desc].snapshot_leader - 1;
    if (lead > fd || lead >= MAXFD || handles[lead].file != file)
        return -EINVAL;

    struct fb34_fork_fd rec;
    memset(&rec, 0, sizeof rec);
    rec.magic = FB34_FD_MAGIC;
    rec.kind = kind;
    rec.fd = fd;
    rec.leader = lead;
    rec.flags = file_status(fd);
    rec.cloexec = !!handles[fd].cloexec;
    rec.clock = handles[lead].kind;
    zx_handle_t parts[2] = {0, 0};
    unsigned n = 0;
    int rc = 0;
    struct fb34_bpf_sent *tracked = NULL;

    if (lead == fd) {
        switch (kind) {
        case FB34_FD_TIMER:
            rc = timerfd_fork_prepare(fd);
            if (!rc && zx_handle_duplicate(handles[fd].event, ZX_RIGHT_SAME_RIGHTS, &parts[0]))
                rc = -ENOMEM;
            if (!rc && zx_handle_duplicate(handles[fd].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1]))
                rc = -ENOMEM;
            n = 2;
            break;
        case FB34_FD_SIGNAL:
            rc = signal_fd_fork_prepare(fd);
            if (!rc && zx_handle_duplicate(handles[fd].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[0]))
                rc = -ENOMEM;
            n = 1;
            break;
        case FB34_FD_PIDFD:
            rec.pidfd = handles[fd].pidfd;
            if (rec.pidfd.target <= 0 || rec.pidfd.target >= FL_PID_LIMIT ||
                !rec.pidfd.generation || !handles[fd].event_state || !handles[fd].event_vmo ||
                atomic_load(&handles[fd].event_state->remaining) != PIDFD_SHARED_MAGIC)
                rc = -EINVAL;
            if (!rc && zx_handle_duplicate(handles[fd].event,
                                           ZX_RIGHT_WAIT | ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | ZX_RIGHT_INSPECT, &parts[0]))
                rc = -ENOMEM;
            if (!rc && zx_handle_duplicate(handles[fd].event_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[1]))
                rc = -ENOMEM;
            n = 2;
            break;
        case FB34_FD_BPF:
            rc = bpf_fork_export((int)fd, &parts[0], &rec.obj_id, &rec.bpf_kind, &rec.koid);
            n = 1;
            if (!rc) {
                tracked = calloc(1, sizeof *tracked);
                if (!tracked) {
                    bpf_send_release(rec.bpf_kind, rec.obj_id);
                    rc = -ENOMEM;
                } else {
                    tracked->obj_id = rec.obj_id;
                    tracked->kind = rec.bpf_kind;
                }
            }
            break;
        case FB34_FD_TRACE_MARKER:
            rec.marker.pos = handles[fd].pos;
            rc = debug_pseudo_trace_marker_export(file, &rec.marker);
            rec.marker.pos = handles[fd].pos;
            break;
        case FB34_FD_QOS:
            break;
        default:
            return -EINVAL;
        }
    } else {
        // Every alias record authenticates against the already restored leader.
        switch (kind) {
        case FB34_FD_PIDFD:
            rec.pidfd = handles[fd].pidfd;
            break;
        case FB34_FD_BPF: {
            bpf_open_t *o = bpf_open_from_fd((int)lead, 0);
            if (!o) {
                rc = -EINVAL;
                break;
            }
            rec.obj_id = o->obj_id;
            rec.bpf_kind = o->kind;
            break;
        }
        case FB34_FD_TRACE_MARKER:
            if (!debug_pseudo_trace_marker_is(handles[lead].file))
                rc = -EINVAL;
            break;
        default:
            break;
        }
    }
    if (rc) {
        zx_handle_close_many(parts, 2);
        free(tracked);
        return rc;
    }
    rc = zx_channel_write(channel, 0, &rec, sizeof rec, parts, n);
    if (rc) {
        fb34_bpf_sent_drop(tracked);
        return rc == ZX_ERR_NO_MEMORY ? -ENOMEM : -EIO;
    }
    if (tracked) {
        tracked->next = *sent;
        *sent = tracked;
    }
    return 1;
}

int fb34_snapshot(zx_handle_t channel, unsigned *count) {
    if (!count)
        return -EINVAL;
    *count = 0;
    struct fb34_bpf_sent *sent = NULL;
    FOR_OPEN_FD(int, fd, 0) {
        int rc = fb34_snapshot_one(channel, (unsigned)fd, &sent);
        if (rc < 0) {
            fb34_bpf_sent_drop(sent);
            return rc;
        }
        *count += (unsigned)rc;
    }
    while (sent) {
        struct fb34_bpf_sent *next = sent->next;
        free(sent);
        sent = next;
    }
    return 0;
}

static int fb34_basic(zx_handle_t handle, unsigned type, zx_info_handle_basic_t *out) {
    if (!handle || zx_object_get_info(handle, ZX_INFO_HANDLE_BASIC, out, sizeof *out, NULL, NULL) ||
        out->type != type)
        return -EINVAL;
    return 0;
}

// attach_event_state maps the exact incoming VMO. Validate its tag before the
// descriptor becomes visible, and undo the mapping on a malformed message.
static int fb34_attach_tagged(unsigned fd, zx_handle_t vmo, uint64_t tag) {
    uint64_t bytes = 0;
    if (zx_vmo_get_size(vmo, &bytes) || bytes != 4096)
        return -EINVAL;
    int rc = attach_event_state(fd, vmo);
    if (rc)
        return rc;
    uint64_t mask = atomic_load(&handles[fd].event_state->count);
    if (atomic_load(&handles[fd].event_state->remaining) != tag ||
        (tag == SIGNALFD_SHARED_MAGIC && (mask & ((1ULL << 8) | (1ULL << 18))))) {
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)handles[fd].event_state, 4096);
        handles[fd].event_state = NULL;
        handles[fd].event_vmo = 0;
        return -EINVAL;
    }
    return 0;
}

static int fb34_leader_matches(const struct fb34_fork_fd *m) {
    unsigned lead = m->leader, kind = m->kind;
    if (lead >= m->fd || !handles[lead].file || description(lead) != lead ||
        fb34_kind(handles[lead].file) != kind)
        return 0;
    switch (kind) {
    case FB34_FD_TIMER:
        return handles[lead].kind == m->clock && handles[lead].event && handles[lead].event_state;
    case FB34_FD_SIGNAL:
        return handles[lead].event && handles[lead].event_state;
    case FB34_FD_PIDFD:
        return handles[lead].event && handles[lead].event_state &&
               handles[lead].pidfd.target == m->pidfd.target &&
               handles[lead].pidfd.generation == m->pidfd.generation;
    case FB34_FD_BPF: {
        bpf_open_t *o = bpf_open_from_fd((int)lead, 0);
        return o && o->obj_id == m->obj_id && o->kind == m->bpf_kind;
    }
    case FB34_FD_TRACE_MARKER:
        return debug_pseudo_trace_marker_is(handles[lead].file);
    case FB34_FD_QOS:
        return fb34_qos_node(handles[lead].file);
    default:
        return 0;
    }
}

static int fb34_inherit_one(const struct fb34_fork_fd *m, zx_handle_t parts[2], unsigned n,
                            unsigned child_pid) {
    if (m->magic != FB34_FD_MAGIC || m->kind < FB34_FD_TIMER || m->kind > FB34_FD_QOS ||
        m->fd >= MAXFD || m->leader > m->fd || m->cloexec > 1 || m->reserved[0] ||
        m->reserved[1] || m->reserved[2] || m->reserved[3] || handles[m->fd].file)
        return -EINVAL;
    unsigned fd = m->fd, lead = m->leader;
    int leader = fd == lead;
    unsigned want = leader ? m->kind == FB34_FD_TIMER || m->kind == FB34_FD_PIDFD ? 2u :
                            m->kind == FB34_FD_SIGNAL || m->kind == FB34_FD_BPF ? 1u : 0u : 0u;
    if (n != want || (!leader && !fb34_leader_matches(m)))
        return -EINVAL;

    if (m->kind == FB34_FD_BPF) {
        if (leader)
            return bpf_fork_import(fd, &parts[0], m->obj_id, m->bpf_kind, m->koid,
                                   m->flags, m->cloexec);
        fd_set_file(fd, handles[lead].file);
        owner[fd] = owner[lead] = lead + 1;
        handles[fd].flags = file_status(lead);
        handles[fd].cloexec = m->cloexec;
        return 0;
    }
    if (m->kind == FB34_FD_TRACE_MARKER) {
        if (leader) {
            int rc = debug_pseudo_trace_marker_import(fd, &m->marker, m->flags, m->cloexec);
            return rc;
        }
        fd_set_file(fd, handles[lead].file);
        owner[fd] = owner[lead] = lead + 1;
        handles[fd].flags = file_status(lead);
        handles[fd].cloexec = m->cloexec;
        handles[fd].pos = handles[lead].pos;
        return 0;
    }
    if (m->kind == FB34_FD_QOS) {
#ifdef FL_CORE_IMAGES
        fd_set_file(fd, &qos_node);
        owner[fd] = owner[lead] = lead + 1;
        handles[fd].flags = m->flags;
        handles[fd].cloexec = m->cloexec;
        handles[fd].pos = m->kind == FB34_FD_QOS && leader ? 0 : handles[lead].pos;
        return 0;
#else
        return -EINVAL;
#endif
    }

    zx_handle_t event = 0;
    int rc = 0;
    if (leader) {
        if (m->kind == FB34_FD_PIDFD) {
            zx_info_handle_basic_t info;
            rc = fb34_basic(parts[0], ZX_OBJ_TYPE_PROCESS, &info);
            if (!rc && !(info.rights & ZX_RIGHT_WAIT))
                rc = -EACCES;
        } else if (m->kind == FB34_FD_TIMER) {
            zx_info_handle_basic_t info;
            rc = fb34_basic(parts[0], ZX_OBJ_TYPE_TIMER, &info);
        }
        if (rc)
            return rc;
        event = parts[0];
    } else if (zx_handle_duplicate(handles[lead].event, ZX_RIGHT_SAME_RIGHTS, &event)) {
        return -ENOMEM;
    }

    if (m->kind == FB34_FD_TIMER) {
        if (leader) {
            rc = timerfd_fork_attach(fd, parts[1], m->clock);
            if (!rc)
                parts[1] = 0;
        }
        if (rc)
            goto fail_event;
        handles[fd].kind = m->clock;
        handles[fd].flags = leader ? atomic_load(&handles[fd].event_state->flags) : file_status(lead);
    } else if (m->kind == FB34_FD_SIGNAL) {
        if (leader) {
            rc = fb34_attach_tagged(fd, parts[0], SIGNALFD_SHARED_MAGIC);
            if (!rc)
                parts[0] = 0;
        }
        if (rc)
            goto fail_event;
        event = leader ? 0 : event; // a new local leader event is created below
        if (leader && zx_event_create(0, &event)) {
            rc = -ENOMEM;
            goto fail_state;
        }
        handles[fd].counter = signal_fd_mask(fd);
        handles[fd].flags = leader ? atomic_load(&handles[fd].event_state->flags) : file_status(lead);
        signal_reader[fd] = child_pid;
        ++signal_fds;
        if (fd >= signal_high)
            signal_high = fd + 1;
    } else if (m->kind == FB34_FD_PIDFD) {
        if (leader) {
            rc = fb34_attach_tagged(fd, parts[1], PIDFD_SHARED_MAGIC);
            if (!rc)
                parts[1] = 0;
        }
        if (rc)
            goto fail_event;
        handles[fd].pidfd = m->pidfd;
        handles[fd].flags = leader ? atomic_load(&handles[fd].event_state->flags) : file_status(lead);
    } else {
        rc = -EINVAL;
        goto fail_event;
    }

    if (leader)
        parts[0] = 0; // timer/pidfd event transferred; signal parts[0] was the VMO
    else
        owner[fd] = owner[lead] = lead + 1;
    handles[fd].event = event;
    handles[fd].cloexec = m->cloexec;
    const struct file *node = m->kind == FB34_FD_TIMER ? &timer_node :
                              m->kind == FB34_FD_SIGNAL ? &signal_node : &pidfd_node;
    fd_set_file(fd, node);
    if (fd < 3)
        redirected[fd] = 1;
    return 0;

fail_state:
    if (handles[fd].event_vmo) {
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)handles[fd].event_state, 4096);
        zx_handle_close(handles[fd].event_vmo);
        handles[fd].event_state = NULL;
        handles[fd].event_vmo = 0;
    }
fail_event:
    if (!leader && event)
        zx_handle_close(event);
    return rc;
}

int fb34_inherit(zx_handle_t channel, unsigned count, unsigned child_pid) {
    if (count > MAXFD)
        return -EINVAL;
    while (count--) {
        struct fb34_fork_fd rec;
        zx_handle_t parts[2] = {0, 0};
        uint32_t bytes = 0, n = 0;
        int rc = zx_channel_read(channel, 0, &rec, parts, sizeof rec, 2, &bytes, &n);
        if (rc)
            return rc;
        if (n > 2 || bytes != sizeof rec)
            rc = -EINVAL;
        else
            rc = fb34_inherit_one(&rec, parts, n, child_pid);
        zx_handle_close_many(parts, n);
        if (rc)
            return rc;
    }
    return 0;
}
