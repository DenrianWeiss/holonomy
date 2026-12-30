// SPDX-License-Identifier: MIT
#pragma once
#include "pixel-pager.h"
#include <stdatomic.h>
// Exclusive owner of a dedicated vtest stream. A framing or timeout error
// poisons the stream. Never resume on a partial reply.
struct pixel_stream {
    zx_handle_t socket;
    uint32_t token;
    unsigned char buffer[PIXEL_CHUNK];
    int failed;
    atomic_uint bytes;
};
static int pixel_io(struct pixel_stream *s, void *data, size_t n, int write) {
    zx_time_t until = zx_deadline_after(3000000000L);
    if (s->failed) return -1;
    while (n) {
        size_t done = 0;
        zx_status_t rc = write ? zx_socket_write(s->socket,0,data,n,&done)
                               : zx_socket_read(s->socket,0,data,n,&done);
        if (rc == ZX_ERR_SHOULD_WAIT) {
            zx_signals_t mask = write ? ZX_SOCKET_WRITABLE : ZX_SOCKET_READABLE;
            zx_signals_t seen;
            if (!zx_object_wait_one(s->socket,mask|ZX_SOCKET_PEER_CLOSED,until,&seen) &&
                (seen & mask)) continue;
        }
        if (rc || !done) return s->failed = -1;
        data = (unsigned char *)data + done;
        n -= done;
    }
    return 0;
}
static inline zx_status_t pixel_gpu_fetch(void *opaque, uint64_t off, size_t n, zx_handle_t aux) {
    struct pixel_stream *s = opaque;
    if (!s->token || !n || n > PIXEL_CHUNK || off > 8294400-n || ((off|n)&4095))
        return ZX_ERR_INVALID_ARGS;
    uint32_t req[] = {3,39,s->token,off,n}, size;
    if (pixel_io(s,req,sizeof req,1) || pixel_io(s,&size,4,0) || size != n ||
        pixel_io(s,s->buffer,n,0)) {
        s->failed = -1;
        return ZX_ERR_IO;
    }
    atomic_fetch_add(&s->bytes,n);
    return zx_vmo_write(aux,s->buffer,0,n);
}
static inline int pixel_submit(struct pixel_stream *s, uint32_t resource) {
    uint32_t req[] = {1,39,resource};
    return s->token || pixel_io(s,req,sizeof req,1) || pixel_io(s,&s->token,4,0) || !s->token;
}
static inline int pixel_retire(struct pixel_stream *s) {
    uint32_t req[] = {2,39,s->token,0}, result;
    if (!s->token || pixel_io(s,req,sizeof req,1) || pixel_io(s,&result,4,0) || result != 1)
        return -1;
    s->token = 0;
    return 0;
}
