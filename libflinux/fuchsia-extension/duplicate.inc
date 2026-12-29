static void memfd_attach(unsigned, struct guest_memfd *, unsigned);
// Aliases share the open file description. The descriptor itself owns
// FD_CLOEXEC. Store the leader plus one so stdin can also lead a group.
static const struct file timer_node = {"anon_inode:[timerfd]", NULL, 0, 0};
static const struct file event_node, socket_node, epoll_node, signal_node, notify_node;
static void signal_fd_duplicate(unsigned, unsigned);
static const struct file oom_node, encaps_node;
#ifdef FL_CORE_IMAGES
static const struct file watchdog_node, sign_node;
#endif
static const struct file pidfd_node = {"anon_inode:[pidfd]", NULL, 0, 0};
static const struct file fan_node = {"anon_inode:[fanotify]", NULL, 0, 0};
static const struct file block_node = {"anon_inode:[monitorfd]", NULL, 0, 0};
static unsigned block_monitor_refs;
static unsigned redirected[3];
static unsigned description(unsigned fd) {
    return owner[fd] ? owner[fd] - 1 : fd;
}
static unsigned file_status(unsigned fd) {
    struct guest_handle *h = &handles[description(fd)];
    return h->event_state ? atomic_load(&h->event_state->flags) : h->flags;
}
static int change_fd_flags(unsigned fd, unsigned mask, unsigned flags) {
    struct guest_handle *h = &handles[description(fd)];
    if (h->file == &linux_slot) {
        unsigned changed = (h->flags & ~mask) | (flags & mask);
        if (changed == h->flags)
            return 0;
        if (!linux_ops.set_flags)
            return -95;
        int rc = linux_ops.set_flags(h->linux_file, changed);
        if (rc)
            return rc;
        h->flags = changed;
    } else if (h->event_state) {
        unsigned old = atomic_load(&h->event_state->flags);
        while (!atomic_compare_exchange_weak(&h->event_state->flags, &old,
                                             (old & ~mask) | (flags & mask))) {}
    } else {
        h->flags = (h->flags & ~mask) | (flags & mask);
    }
    return 0;
}
// Connected sockets, listeners and datagrams have one mutable endpoint.
// Moving the leader transfers ownership, never opening another connection.
// Pipe/socketpair FDs already carry their own handles for fork and SCM_RIGHTS.
static void promote_socket(unsigned fd, unsigned next) {
    struct guest_handle *src = &handles[fd], *dst = &handles[next];
    dst->passcred = src->passcred;
    dst->sndbuf = src->sndbuf;
    dst->rcvbuf = src->rcvbuf;
    memcpy(dst->timeout, src->timeout, sizeof src->timeout);
    if (src->paired || src->pipe_end)
        return;
    dst->connected = src->connected;
    dst->listener = src->listener;
    dst->datagram = src->datagram;
    dst->pending = src->pending;
    dst->spawn_control = src->spawn_control;
    src->connected = src->listener = src->datagram = src->pending = src->spawn_control = 0;
    dst->peer = src->peer;
    dst->peer_args = src->peer_args;
    src->peer_args = NULL;
    if (dst->peer_args)
        dst->peer_args->socket_fd = next;
    dst->connected_hilog = src->connected_hilog;
    dst->spawn_side = src->spawn_side;
    dst->listening = src->listening;
    dst->ref = src->ref;
    dst->netlink = src->netlink;
    dst->nl_port = src->nl_port;
    dst->mode = src->mode;
    dst->uid = src->uid;
    dst->gid = src->gid;
    dst->length = src->length;
    memcpy(dst->address, src->address, sizeof src->address);
    FOR_OPEN_FD(unsigned, i, 0)
        if (handles[i].file == &socket_node && handles[i].ref == fd && fd)
            handles[i].ref = next;
}
static void release_description(unsigned fd) {
    unsigned next = 0;
    if (owner[fd] == fd + 1) {
        FOR_OPEN_FD(unsigned, i, 0) {
            if (i == fd || owner[i] != fd + 1)
                continue;
            if (!next) {
                next = i + 1;
                // All aliases use the leader's ashmem description, even
                // before the first mmap creates the data VMO. Move ownership
                // on leader close so only the final close unmaps control.
                if (handles[fd].file == &ashmem_node) {
                    handles[i].ash = handles[fd].ash;
                    handles[fd].ash = (struct ashmem){0};
                }
                handles[i].pos = handles[fd].pos;
                if (bbox_node(handles[fd].file))
                    handles[i].kind = handles[fd].kind;
#ifdef FL_NVE
                handles[i].oem_volume = handles[fd].oem_volume;
                handles[fd].oem_volume = 0;
#endif
                handles[i].flags = file_status(fd);
                handles[i].flock_mode = handles[fd].flock_mode;
                handles[i].ws_ofd = handles[fd].ws_ofd;
                handles[fd].ws_ofd = 0;
                for (unsigned k = 0; k < record_locks.count; ++k)
                    if (record_locks.locks[k].owner == ~(int)fd)
                        record_locks.locks[k].owner = ~(int)i;
                handles[i].counter = handles[fd].counter;
                handles[i].rights_pending = handles[fd].rights_pending;
                handles[i].stream_left = handles[fd].stream_left;
                handles[fd].rights_pending = NULL;
                handles[fd].stream_left = 0;
                handles[i].kmsg_open = handles[fd].kmsg_open;
                handles[fd].kmsg_open = NULL;
                handles[i].event_state = handles[fd].event_state;
                handles[i].bms_watch = handles[fd].bms_watch;
                handles[i].event_vmo = handles[fd].event_vmo;
                handles[i].epoll = handles[fd].epoll;
                handles[i].epoll_vmo = handles[fd].epoll_vmo;
                handles[fd].event_state = NULL;
                handles[fd].event_vmo = 0;
                handles[fd].epoll = NULL;
                handles[fd].epoll_vmo = 0;
                if (handles[fd].file == &socket_node)
                    promote_socket(fd, i);
                if (handles[fd].file == &inet_socket_node)
                    memcpy(handles[i].timeout, handles[fd].timeout, sizeof handles[i].timeout);
                if (handles[fd].file == &timer_node) {
                    handles[i].timer_next = handles[fd].timer_next;
                    handles[i].timer_period = handles[fd].timer_period;
                    handles[i].kind = handles[fd].kind;
                    handles[i].timeout[0] = handles[fd].timeout[0];
                    handles[i].timeout[1] = handles[fd].timeout[1];
                }
            }
            owner[i] = next;
        }
    }
    package_retarget(fd, next ? next - 1 : MAXFD);
    owner[fd] = 0;
}
static void close_fd(int);
static int stream_device(const struct file *file) {
    return file && file->mode >> 12 == 2 && file->path &&
           (!strcmp(file->path, "/dev/null") || !strcmp(file->path, "/dev/console") ||
            bbox_node(file) || !strcmp(file->path, "/dev/kmsg"));
}
// These pseudo-nodes carry no per-descriptor driver session. Their access
// checks are performed at open and/or on each I/O using the caller identity.
static int shared_pseudo_file(const struct file *file) {
    return file == &limits_node || file == &status_node || file == &thread_status_node ||
           file == &self_dir || file == &cmdline_node || file == &oom_node ||
           file == &encaps_node ||
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
           (file && boot_device_index(file) >= 0 && file->mode >> 12 == 8) ||
#endif
#ifdef FL_CORE_IMAGES
           extra_dev_is(file) || file == &qos_node || file == &watchdog_node || file == &sign_node ||
#endif
#ifdef FL_TEE_SIM
           file == &tc_node || file == &tc_private ||
#endif
           (file->path && file->mode >> 12 == 2 &&
            (!strcmp(file->path, "/dev/binder") || !strcmp(file->path, "/dev/zero") ||
             !strcmp(file->path, "/dev/random") ||
             !strcmp(file->path, "/dev/urandom") || !strcmp(file->path, "/dev/access_token_id")));
}
static int plain_file(const struct file *file) {
    if (!file || ((file->mode >> 12) != 8 && (file->mode >> 12) != 4))
        return 0;
    uintptr_t delta = (uintptr_t)file - (uintptr_t)files;
    return proc_mount_node(file) || debug_pseudo_node_is(file) ||
           (delta % sizeof *files == 0 && delta / sizeof *files < file_count) ||
           bundle_view(file) || (param_index(file) >= 0 && file->path &&
           (storage_tree(file->path) || !strncmp(file->path, "/tmp/", 5) || !*file->path));
}
// Before redirection the launcher supplies stdin as /dev/null and the
// two output streams as /dev/console. A closed slot stays closed.
static void materialize_stdio(unsigned fd) {
    if (fd < 3 && !handles[fd].file && !redirected[fd]) {
        fd_set_file(fd, lookup(fd ? "/dev/console" : "/dev/null"));
        handles[fd].flags = fd ? 1 : 0;
        redirected[fd] = 1;
    }
}
static int descriptor_occupied(unsigned fd) {
    return handles[fd].file || (fd < 3 && !redirected[fd]);
}
static long guest_close_range(unsigned first, unsigned last, unsigned flags) {
    if (first > last || (flags & ~6u))
        return -22;
    // A process with no sharing peers already owns its descriptor table.
    // Do not close another thread's descriptors if it needs a private copy.
    if ((flags & 2) && guest_files_shared())
        return -95;
    if (last >= MAXFD)
        last = MAXFD - 1;
    // Include initially implicit standard streams even before materialization.
    for (unsigned i = first; i <= last && i < 3; ++i)
        materialize_stdio(i);
    for (unsigned i = fd_find(first, 1); i <= last; i = fd_find(i + 1, 1)) {
        if (!handles[i].file || (handles[i].file == &linux_slot && !handles[i].linux_file))
            continue;
        if (flags & 4)
            handles[i].cloexec = 1;
        else
            close_fd(i);
    }
    return 0;
}

static long guest_pipe_size(unsigned fd, unsigned cmd, uint64_t size) {
    if (!handles[fd].pipe_end || !handles[fd].connected)
        return -9;
    zx_info_socket_t info;
    if (zx_object_get_info(handles[fd].connected, ZX_INFO_SOCKET, &info, sizeof info, NULL, NULL))
        return -5;
    size_t limit = info.rx_buf_max;
    if (cmd == 1032)
        return (long)limit;
    // Zircon buffers have a fixed upper limit. Report the actual capacity
    // for an already satisfied request. Never pretend a larger buffer exists.
    if (size > (1UL << 31))
        return -22;
    size_t used = handles[fd].pipe_end == 1 ? info.rx_buf_size : info.tx_buf_size;
    size_t rounded = 4096;
    while (rounded < size)
        rounded *= 2;
    if (rounded < used)
        return -16;
    return rounded <= limit ? (long)limit : -95;
}

static long duplicate_file(int fd, int target, int exact, int cloexec) {
    if (exact && target == fd)
        return -22;
    const struct file *file = installed_linux_fd(fd) ? &linux_slot : by_fd(fd);
    if (!file)
        return -9;
    unsigned limit = guest_nofile_limit();
    if ((unsigned)target >= limit)
        return exact ? -9 : -22;
    if (!exact) {
        while (target < 3 && (unsigned)target < limit && descriptor_occupied(target))
            ++target;
        target = fd_find(target, 0);
        if ((unsigned)target >= limit)
            return -24;
    }
    // The native backend may have reserved, but not yet installed, a slot.
    if (handles[target].file == &linux_slot && !handles[target].linux_file)
        return -16;
    int pair = file == &socket_node && (handles[fd].pipe_end || handles[fd].paired);
    struct fl_dma *dma = dma_by_fd(fd), *copy = NULL;
    if (file != &linux_slot && !handles[fd].memfd && !handles[fd].mount_file && file != &socket_node &&
        file != &inet_socket_node &&
        file != &event_node && file != &timer_node && file != &epoll_node &&
        file != &signal_node && file != &notify_node && !input_device(file) &&
        file != &pidfd_node && !heap_device(file) && !dma &&
#ifdef FL_NVE
        !guest_oem_node(file) &&
#endif
        file != &ashmem_node &&
        file != &block_node && file != &fan_node && !plain_file(file) &&
        !stream_device(file) && !shared_pseudo_file(file) && !pty_node_is(file) && !fl_ffs_node(file) && !bpf_node_is(file) &&
        !(handles[fd].peer_args && file == &handles[fd].peer_args->node)) {
        static unsigned unsupported;
        unsigned n = ++unsupported;
        if (!(n & (n - 1))) {
            char line[116];
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            snprintf(line, sizeof line, "FL_DUP_UNSUPPORTED pid=%u type=%u event=%u samples=%u\n",
                     pid, (unsigned)file->mode >> 12, !!handles[fd].event, n);
            zx_debug_write(line, strlen(line));
        }
        return -95;
    }
    // Stage every fallible allocation before replacing an existing descriptor.
    zx_handle_t event = 0, connected = 0, port = 0, control = 0, inet_ch = 0;
    if (file == &linux_slot) {
        if (linux_ops.get)
            linux_ops.get(handles[fd].linux_file);
    } else if (dma) {
        copy = calloc(1, sizeof *copy);
        if (!copy)
            return -12;
        zx_handle_t pair[2];
        int rc = fl_dma_export_pair(dma, pair);
        if (rc) {
            free(copy);
            return rc;
        }
        rc = fl_dma_import_pair(copy, (struct dma_buf *)copy, pair, dma->flags & 3);
        if (rc) {
            zx_handle_close_many(pair, 2);
            free(copy);
            return rc;
        }
    } else if (file == &epoll_node) {
        if (zx_handle_duplicate(handles[fd].port, ZX_RIGHT_SAME_RIGHTS, &port))
            return -24;
    } else {
        if (handles[fd].event &&
            zx_handle_duplicate(handles[fd].event, ZX_RIGHT_SAME_RIGHTS, &event))
            return -24;
        if (pair && zx_handle_duplicate(handles[fd].connected, ZX_RIGHT_SAME_RIGHTS, &connected)) {
            if (event)
                zx_handle_close(event);
            return -24;
        }
        if (pair && handles[fd].paired &&
            zx_handle_duplicate(handles[fd].spawn_control, ZX_RIGHT_SAME_RIGHTS, &control)) {
            if (event)
                zx_handle_close(event);
            zx_handle_close(connected);
            return -24;
        }
        if (handles[fd].inet_ch &&
            inet_clone_channel(handles[fd].inet_ch, &inet_ch)) {
            if (event)
                zx_handle_close(event);
            if (connected)
                zx_handle_close(connected);
            if (control)
                zx_handle_close(control);
            return -24;
        }
    }
    if (handles[target].file)
        close_fd(target);
    if (target < 3)
        redirected[target] = 1;
    owner[target] = owner[fd] = description(fd) + 1;
    if (copy) {
        handles[target].dma_alias = copy;
        install_dma(target, handles[fd].buffer_owner);
    } else if (handles[fd].memfd)
        memfd_attach(target, handles[fd].memfd, cloexec);
    else
        fd_set_file(target, file);
    if (file == &linux_slot) {
        handles[target].linux_file = handles[fd].linux_file;
        handles[target].watch = handles[fd].watch;
        handles[target].socket_get = handles[fd].socket_get;
    }
    mount_file_dup(fd, target);
    handles[target].flags = file_status(fd);
    handles[target].cloexec = cloexec;
    if (file == &ashmem_node || guest_rom_file(file))
        strcpy(handles[target].buffer_owner, handles[description(fd)].buffer_owner);
#ifdef FL_TEE_SIM
    if (handles[fd].tc) {
        handles[target].tc = handles[fd].tc;
        ++handles[target].tc->descriptors;
    }
#endif
#ifdef FL_CORE_IMAGES
    handles[target].sign_slot = handles[fd].sign_slot;
#endif
    handles[target].event = event;
    handles[target].inet_ch = inet_ch;
    if (file == &inet_socket_node) {
        inet_fd_fam[target] = inet_fd_fam[description(fd)];
        strcpy(handles[target].buffer_owner, handles[description(fd)].buffer_owner);
    }
    handles[target].port = port;
    if (file == &signal_node)
        signal_fd_duplicate(fd, target);
    handles[target].pidfd = handles[fd].pidfd;
    handles[target].oom_pid = handles[fd].oom_pid;
    handles[target].oom_generation = handles[fd].oom_generation;
    if (handles[fd].peer_args && file == &handles[fd].peer_args->node) {
        handles[target].peer_args = handles[fd].peer_args;
        ++handles[target].peer_args->refs;
    }
    if (file == &block_node)
        ++block_monitor_refs;
    handles[target].kind = handles[fd].kind;
    handles[target].unix_netns = handles[description(fd)].unix_netns;
    if (file == &socket_node)
        handles[target].ref = handles[description(fd)].ref;
    if (pair) {
        handles[target].connected = connected;
        handles[target].spawn_control = control;
        handles[target].pipe_end = handles[fd].pipe_end;
        handles[target].paired = handles[fd].paired;
        handles[target].peer = handles[fd].peer;
        handles[target].passcred = handles[fd].passcred;
        handles[target].sndbuf = handles[fd].sndbuf;
        handles[target].rcvbuf = handles[fd].rcvbuf;
        strcpy(handles[target].buffer_owner, handles[fd].buffer_owner);
    }
    return target;
}
