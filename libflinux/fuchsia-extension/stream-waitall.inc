// SPDX-License-Identifier: GPL-2.0-only
// Continue after copying and accounting for the first AF_UNIX stream
// fragment. Only private copies of iovecs are advanced. As in unix_stream_read,
// return partial progress at an ancillary boundary, EOF, signal or timeout.
static size_t stream_waitall(struct stream_guard *guard, struct vector *vec, size_t count,
                             size_t done, char *buffer, size_t capacity, zx_time_t deadline,
                             unsigned flags, int framed) {
    int fd = guard->fd;
    zx_handle_t socket = handles[fd].connected;
    zx_koid_t koid = stream_koid(socket);
    size_t advance = done;
    while (koid) {
        while (count && advance >= vec->len) {
            advance -= vec->len;
            ++vec;
            --count;
        }
        if (!count)
            break;
        vec->ptr += advance;
        vec->len -= advance;
        size_t want = vec->len < capacity ? vec->len : capacity;
        if (deadline) {
            stream_unlock(guard);
            if (socket_wait_io(socket, ZX_SOCKET_READABLE, deadline, 0, NULL) ||
                handles[fd].connected != socket || stream_koid(socket) != koid)
                break;
            if (framed && stream_lock(guard, deadline))
                break;
        }
        if (framed) {
            if (rights_limit_read(guard, flags, &want, deadline))
                break;
            struct rights_envelope *pending = handles[description(fd)].rights_pending;
            if (pending && pending->count)
                break;
        }
        size_t got = 0;
        if (zx_socket_read(socket, 0, buffer, want, &got) || !got)
            break;
        if (framed && rights_finish_read(fd, NULL, 0, flags, got, 0, 0))
            break;
        if (copyout(vec->ptr, buffer, got) < 0)
            break;
        done += got;
        advance = got;
    }
    return done;
}
