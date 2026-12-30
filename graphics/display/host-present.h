// SPDX-License-Identifier: MIT
#pragma once
#include "host-frame.h"
#include "pixel-transport.h"
extern zx_handle_t fl_gadget_endpoint(unsigned);
static struct pixel_stream host_stream;
static uint32_t host_visible;

static zx_status_t host_read_pages(void *opaque, uint64_t off, size_t n, zx_handle_t aux) {
    struct pixel_stream *s = opaque;
    if (!s->token || n > PIXEL_CHUNK || !n || off > FB_BYTES-n || ((off|n)&4095))
        return ZX_ERR_INVALID_ARGS;
    uint32_t req[] = {s->token,0,off,n}, size;
    if (pixel_io(s,req,sizeof req,1) || pixel_io(s,&size,4,0)) return ZX_ERR_IO;
    if (!size) return ZX_ERR_IO;
    if (size != n || pixel_io(s,s->buffer,n,0)) {
        s->failed = -1;
        return ZX_ERR_IO;
    }
    atomic_fetch_add(&s->bytes,n);
    return zx_vmo_write(aux,s->buffer,0,n);
}
// Check a real, sparse CPU consumer against the normal VirtIO image.
// The control stream is exclusive until the pager has joined. Never hold
// the producer's vtest stream, DMA lock or the guest gate across a fault.
static void host_verify(uint32_t frame, uint32_t token) {
    static struct pixel_pager pager;
    zx_handle_t reader;
    host_stream.token = token;
    atomic_store(&host_stream.bytes,0);
    if (pixel_open(&pager,FB_BYTES,host_read_pages,&host_stream,&reader)) return;
    uint32_t pixel[2] = {0}, ref[2] = {0}, now = 0;
    size_t start = ((size_t)FB_WIDTH*(FB_HEIGHT/3)+FB_WIDTH/3)*4;
    size_t end = FB_BYTES-4-start;
    int rc = zx_vmo_read(reader,pixel,start,4) || zx_vmo_read(reader,pixel+1,end,4) ||
             zx_vmo_read(guest_fb,ref,start,4) || zx_vmo_read(guest_fb,ref+1,end,4) ||
             fb_power_word(guest_fb,FB_FRAME_COUNT,&now);
    zx_handle_close(reader);
    if (pixel_close(&pager)) host_stream.failed = -1;
    LOG("FL_IO_PAGE frame=%u token=%u bytes=%u stable=%d equal=%d rc=%d\n",
        frame,token,atomic_load(&host_stream.bytes),now==frame,
        !rc && !(((pixel[0]^ref[0])|(pixel[1]^ref[1]))&0xffffff),rc);
}
static uint32_t host_exchange(struct fl_host_frame f) {
    uint32_t req[] = {f.koid,f.koid>>32,f.token,0}, result;
    if (!host_stream.socket) host_stream.socket = fl_gadget_endpoint(6);
    if (!host_stream.socket || zx_object_wait_one(host_stream.socket,ZX_USER_SIGNAL_0,0,NULL))
        return 0;
    if (pixel_io(&host_stream,req,sizeof req,1) ||
        pixel_io(&host_stream,&result,4,0)) return 0;
    return result;
}
static void host_present(uint32_t frame) {
    struct fl_host_frame f;
    static unsigned shown;
    if (frame && !zx_vmo_read(guest_fb,&f,FB_BYTES+FL_HOST_CURRENT,sizeof f) &&
        f.frame == frame && f.token && f.koid && host_exchange(f) == f.token) {
        host_visible = f.token;
        ++shown;
        if (shown <= 8 || !(shown & 127)) host_verify(frame,f.token);
        if (shown <= 2048)
            LOG("FL_IO_PRESENT n=%u id=%u token=%u end=%ld\n",shown,frame,f.token,
                (long)(zx_clock_get_monotonic()/1000));
    } else if (host_visible) {
        host_exchange((struct fl_host_frame){0});
        host_visible = 0;
    }
}
