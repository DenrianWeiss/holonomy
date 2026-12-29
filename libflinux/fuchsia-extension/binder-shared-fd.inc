static int binder_shared_export(int fd, struct binder_fd_metadata *meta, zx_handle_t *v) {
    const struct file *f = by_fd(fd);
    if (!f)
        return -EBADF;
    if (guest_path_fd(fd))
        return -EBADF;
    unsigned lead = description(fd);
    zx_handle_t data, state;
    zx_rights_t rights = ZX_RIGHT_SAME_RIGHTS;
    if (f == &socket_node && handles[fd].pipe_end) {
        unsigned end = handles[fd].pipe_end;
        if (end > 2 || (file_status(fd) & 3) != end - 1)
            return -EBADF;
        meta->kind = FL_BUFFER_PIPE;
        meta->flags = end - 1;
        data = handles[fd].connected;
        state = handles[lead].event_vmo;
        rights = ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE | ZX_RIGHT_WAIT | ZX_RIGHT_INSPECT |
                 (end == 1 ? ZX_RIGHT_READ : ZX_RIGHT_WRITE);
    } else if (f == &socket_node && handles[fd].paired &&
               (handles[fd].kind == 1 || handles[fd].kind == 2 || handles[fd].kind == 5)) {
        if (!handles[fd].spawn_control || (file_status(fd) & 3) != 2)
            return -EBADF;
        meta->kind = FL_BUFFER_STREAM;
        meta->flags = 2;
        meta->sock_kind = handles[fd].kind;
        meta->unix_netns = handles[lead].unix_netns;
        data = handles[fd].connected;
        state = handles[lead].event_vmo;
        memcpy(meta->peer_ids, handles[fd].peer.ids, sizeof meta->peer_ids);
        memcpy(meta->peer_domain, handles[fd].peer.domain, sizeof meta->peer_domain);
        memcpy(meta->timeout, handles[lead].timeout, sizeof meta->timeout);
        meta->passcred = handles[lead].passcred;
        meta->sndbuf = handles[lead].sndbuf;
        meta->rcvbuf = handles[lead].rcvbuf;
    } else if (f == &event_node) {
        meta->kind = handles[fd].kind ? FL_BUFFER_SEMAPHORE : FL_BUFFER_EVENT;
        meta->flags = 2;
        data = handles[fd].event;
        state = handles[lead].event_vmo;
    } else if (handles[fd].memfd) {
        meta->kind = FL_BUFFER_MEMFD;
        meta->flags = 2;
        data = handles[fd].memfd->data;
        state = handles[fd].memfd->metadata;
    } else if ((f->mode >> 12) == 8 && !handles[fd].mount_file) {
        unsigned access = file_status(fd) & 3;
        if (access == 3)
            return -EBADF;
        if (backing(f)) {
            int rc = file_pos_init_shared(lead);
            if (rc)
                return rc;
            meta->kind = FL_BUFFER_FILE;
            meta->flags = access;
            meta->file_src = 1;
            meta->file_size = f->size;
            meta->file_mode = f->mode;
            meta->file_pos_init = handles[lead].pos;
            meta->rom_index = 0;
            meta->rom_image = 0;
            meta->rom_size = 0;
            data = backing(f);
            if (access == 0)
                rights = ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_TRANSFER |
                         ZX_RIGHT_DUPLICATE | ZX_RIGHT_INSPECT;
            state = handles[lead].event_vmo;
        } else if (guest_rom_file(f)) {
            uintptr_t delta = files ? (uintptr_t)f - (uintptr_t)files : (uintptr_t)-1;
            if (access != 0)
                return -EBADF;
            if (!files || delta % sizeof *f || delta / sizeof *f >= file_count)
                return -EOPNOTSUPP;
            int rc = file_pos_init_shared(lead);
            if (rc)
                return rc;
            meta->kind = FL_BUFFER_FILE;
            meta->flags = 0;
            meta->file_src = 2;
            meta->file_size = f->size;
            meta->file_mode = f->mode;
            meta->file_pos_init = handles[lead].pos;
            meta->rom_index = (uint32_t)(delta / sizeof *f);
            meta->rom_image = guest_rom_image();
            meta->rom_size = f->size;
            state = handles[lead].event_vmo;
            data = state;
        } else {
            return -EOPNOTSUPP;
        }
    } else {
        return -EBADF;
    }
    int rc = rights_owner(fd, meta->owner);
    if (rc)
        return rc;
    if (!data || !state)
        return -EBADF;
    if (zx_handle_duplicate(data, rights, &v[0]))
        return -ENOMEM;
    if (zx_handle_duplicate(state, ZX_RIGHT_SAME_RIGHTS, &v[1])) {
        zx_handle_close(v[0]);
        return -ENOMEM;
    }
    if (meta->kind == FL_BUFFER_STREAM &&
        zx_handle_duplicate(handles[fd].spawn_control, ZX_RIGHT_SAME_RIGHTS, &v[2])) {
        zx_handle_close(v[1]);
        zx_handle_close(v[0]);
        return -ENOMEM;
    }
    return 0;
}

static int binder_shared_import(int fd, const struct binder_fd_metadata *meta, const zx_handle_t *v) {
    if (meta->kind == FL_BUFFER_FILE) {
        if (meta->flags > 2)
            return -EINVAL;
        uint64_t bytes;
        if (zx_vmo_get_size(v[1], &bytes) || bytes != 4096)
            return -EINVAL;
        zx_info_handle_basic_t info;
        if (meta->file_src == 1) {
            if (zx_object_get_info(v[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
                info.type != ZX_OBJ_TYPE_VMO || !(info.rights & ZX_RIGHT_READ) ||
                (meta->flags && !(info.rights & ZX_RIGHT_WRITE)))
                return -EINVAL;
        } else if (meta->file_src == 2) {
            if (meta->flags || !files || meta->rom_image != guest_rom_image() ||
                meta->rom_index >= file_count)
                return -EINVAL;
            const struct file *rf = &files[meta->rom_index];
            if ((rf->mode >> 12) != 8 || rf->size != meta->rom_size)
                return -EINVAL;
            if (rf->size && !rf->data && (!rf->path || lookup_link(rf->path) != rf))
                return -EIO;
        } else {
            return -EINVAL;
        }
        int rc = attach_event_state(fd, v[1]);
        if (rc)
            return rc;
        unsigned flags = atomic_load(&handles[fd].event_state->flags);
        if ((flags & 3) != meta->flags) {
            zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)handles[fd].event_state, 4096);
            handles[fd].event_state = NULL;
            handles[fd].event_vmo = 0;
            return -EINVAL;
        }
        if (meta->file_src == 1) {
            int wrc = -ENOMEM;
            const struct file *wf = binder_file_workspace_inode(v[0], meta->file_size,
                                                                meta->file_mode, &wrc);
            if (!wf) {
                zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)handles[fd].event_state, 4096);
                handles[fd].event_state = NULL;
                handles[fd].event_vmo = 0;
                return wrc;
            }
            fd_set_file(fd, wf);
        } else {
            fd_set_file(fd, &files[meta->rom_index]);
            zx_handle_close(v[0]);
        }
        handles[fd].flags = flags;
        handles[fd].cloexec = 1;
        handles[fd].pos = (size_t)desc_pos_load(fd);
        strcpy(handles[fd].buffer_owner, meta->owner);
        return fd;
    }
    if (meta->kind == FL_BUFFER_MEMFD) {
        if (meta->flags != 2)
            return -EINVAL;
        int rc = memfd_bind(fd, v[0], v[1], 1, NULL, 0);
        if (rc)
            return rc;
    } else {
        int pipe = meta->kind == FL_BUFFER_PIPE, stream = meta->kind == FL_BUFFER_STREAM;
        int socket = pipe || stream;
        unsigned sock_kind = meta->sock_kind;
        zx_info_handle_basic_t info;
        uint64_t bytes;
        if (stream && sock_kind != 1 && sock_kind != 2 && sock_kind != 5)
            return -EINVAL;
        if (stream && (!memchr(meta->peer_domain, 0, sizeof meta->peer_domain) ||
                       zx_object_get_info(v[2], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
                       info.type != ZX_OBJ_TYPE_SOCKET))
            return -EINVAL;
        if ((!socket && meta->kind != FL_BUFFER_EVENT && meta->kind != FL_BUFFER_SEMAPHORE) ||
            (pipe ? meta->flags > 1 : meta->flags != 2) ||
            zx_object_get_info(v[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
            info.type != (socket ? ZX_OBJ_TYPE_SOCKET : ZX_OBJ_TYPE_EVENT) ||
            (stream && (info.rights & (ZX_RIGHT_READ | ZX_RIGHT_WRITE)) != (ZX_RIGHT_READ | ZX_RIGHT_WRITE)) ||
            (pipe && (info.rights & (ZX_RIGHT_READ | ZX_RIGHT_WRITE)) !=
                     (meta->flags ? ZX_RIGHT_WRITE : ZX_RIGHT_READ)) ||
            zx_vmo_get_size(v[1], &bytes) || bytes != 4096)
            return -EINVAL;
        zx_handle_t event = v[0];
        if (socket && zx_event_create(0, &event))
            return -ENOMEM;
        int rc = attach_event_state(fd, v[1]);
        if (rc) {
            if (socket)
                zx_handle_close(event);
            return rc;
        }
        unsigned flags = atomic_load(&handles[fd].event_state->flags);
        if ((flags & 3) != meta->flags) {
            zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)handles[fd].event_state, 4096);
            handles[fd].event_state = NULL;
            handles[fd].event_vmo = 0;
            if (socket)
                zx_handle_close(event);
            return -EINVAL;
        }
        fd_set_file(fd, socket ? &socket_node : &event_node);
        handles[fd].event = event;
        handles[fd].kind = stream ? sock_kind : (socket || meta->kind == FL_BUFFER_SEMAPHORE);
        handles[fd].flags = flags;
        handles[fd].cloexec = 1;
        if (stream) {
            handles[fd].connected = v[0];
            handles[fd].spawn_control = v[2];
            handles[fd].paired = 1;
            handles[fd].unix_netns = meta->unix_netns;
            handles[fd].passcred = meta->passcred;
            handles[fd].sndbuf = meta->sndbuf;
            handles[fd].rcvbuf = meta->rcvbuf;
            memcpy(handles[fd].peer.ids, meta->peer_ids, sizeof meta->peer_ids);
            memcpy(handles[fd].peer.domain, meta->peer_domain, sizeof meta->peer_domain);
            memcpy(handles[fd].timeout, meta->timeout, sizeof meta->timeout);
        } else if (pipe) {
            handles[fd].connected = v[0];
            handles[fd].pipe_end = meta->flags + 1;
            handles[fd].sndbuf = handles[fd].rcvbuf = socket_buffer_default;
        }
    }
    strcpy(handles[fd].buffer_owner, meta->owner);
    return fd;
}
