// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
struct fl_rect32 { int32_t x,y,w,h; };
struct fl_plane {
    uint64_t koid;
    struct fl_rect32 dest,crop;
    uint32_t id, width,height,stride, z, transform, blend, premul, opacity, fields;
};
struct fl_overlay {
    struct fl_plane plane;
    const uint8_t *data;
    int swap, top, opaque;
};
int fl_plane_lookup(uint64_t koid, struct fl_plane *out);

static inline int fl_plane_valid(const struct fl_plane *p, size_t bytes) {
    struct fl_rect32 r = p->crop;
    return p->width && p->height && p->width <= 16384 && p->height <= 16384 &&
           p->stride >= p->width*4 && !(p->stride&3) &&
           (uint64_t)(p->height-1)*p->stride + 4*p->width <= bytes &&
           p->dest.w>0 && p->dest.h>0 && r.x>=0 && r.y>=0 && r.w>0 && r.h>0 &&
           (uint64_t)r.x+r.w<=p->width && (uint64_t)r.y+r.h<=p->height &&
           p->opacity<=255 && p->transform<=7 && p->premul<=1 &&
           (p->blend==0 || p->blend==2 || p->blend==3);
}
static inline uint32_t fl_rb(uint32_t c) {
    return (c & 0xff00ff00u) | ((c & 255u) << 16) | ((c >> 16) & 255u);
}
static inline uint32_t fl_scale_color(uint32_t c, unsigned scale) {
    uint32_t lo=(c & 0x00ff00ffu)*scale+0x00800080u;
    uint32_t hi=((c>>8) & 0x00ff00ffu)*scale+0x00800080u;
    lo += (lo>>8)&0x00ff00ffu;
    hi += (hi>>8)&0x00ff00ffu;
    return ((lo>>8)&0x00ff00ffu) | (hi&0xff00ff00u);
}
static inline uint32_t fl_over(uint32_t front, uint32_t back) {
    unsigned a=front>>24;
    if (a==255) return front;
    if (!a) return back;
    uint32_t rest=fl_scale_color(back,255-a), out=0;
    for (unsigned j=0;j<32;j+=8) {
        unsigned v=((front>>j)&255)+((rest>>j)&255);
        out |= (uint32_t)(v>255 ? 255 : v)<<j;
    }
    return out;
}
// Client and device planes arrive in bottom-to-top DPU order. The
// client target is premultiplied; transparent holes reveal the lower plane.
static inline uint32_t fl_mix_pixel(const struct fl_overlay *o, int x,int y,uint32_t client) {
    const struct fl_plane *p=&o->plane;
    int64_t u=(int64_t)x-p->dest.x,v=(int64_t)y-p->dest.y;
    if (u<0 || v<0 || u>=p->dest.w || v>=p->dest.h) return client;
    if (!o->top && (client>>24)==255) return client;
    int w=p->crop.w,h=p->crop.h;
    int a=w==p->dest.w ? (int)u : u*w/p->dest.w;
    int b=h==p->dest.h ? (int)v : v*h/p->dest.h;
    if (p->transform==1 || p->transform==3 || p->transform>=6) {
        a=v*w/p->dest.h;
        b=h-1-u*h/p->dest.w;
    }
    switch (p->transform) {
    case 2: case 3: a=w-1-a; b=h-1-b; break;
    case 4: case 6: a=w-1-a; break;
    case 5: case 7: b=h-1-b; break;
    }
    const uint32_t *row=(const uint32_t *)(o->data+(size_t)(p->crop.y+b)*p->stride);
    uint32_t c=row[p->crop.x+a];
    if (o->swap) c=fl_rb(c);
    if (o->opaque || !p->blend) c |= 0xff000000u;
    if (!p->premul && (c>>24)!=255)
        c=(c & 0xff000000u) | (fl_scale_color(c,c>>24)&0xffffff);
    if (p->opacity!=255) c=fl_scale_color(c,p->opacity);
    if (!o->top) return fl_over(client,c);
    return p->blend==2 ? c : fl_over(c,client);
}
