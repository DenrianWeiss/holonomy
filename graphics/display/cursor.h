// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include "ramfb.h"
#include "iova.h"

// Commercial HardCursorBuffer constructor (0x7ba50): 512x512 RGBA_8888.
// Only supervisors map the plane. The control page retains all old offsets.
#define FL_CURSOR_SIDE 512u
#define FL_CURSOR_CAP 44u
#define FL_CURSOR_MAGIC 0x43555231u
#define FL_CURSOR_OFFSET (FB_BYTES + 4096u)
#define FL_CURSOR_PIXELS (4096u + FL_CURSOR_SIDE * FL_CURSOR_SIDE * 4u)
#define FL_IOVA_BYTES ((sizeof(struct fl_iova_table) + 4095u) & ~(size_t)4095u)
#define FL_CURSOR_STORAGE (FL_CURSOR_PIXELS + FL_IOVA_BYTES)
#define FL_CURSOR_SCRATCH (FB_WIDTH * FL_CURSOR_SIDE * 4u)
struct fl_cursor_plane {
    uint32_t busy, serial, vsync, stats, baseline, frames;
    uint32_t bound, active, slot;
    int32_t x, y;
    uint32_t width, height, inset_x, inset_y;
    uint32_t pixels[FL_CURSOR_SIDE * FL_CURSOR_SIDE];
};
_Static_assert(sizeof(struct fl_cursor_plane) <= FL_CURSOR_PIXELS, "cursor plane");
static inline int fl_cursor_lock(struct fl_cursor_plane *p) {
    return !__atomic_exchange_n(&p->busy, 1, __ATOMIC_ACQUIRE);
}
static inline void fl_cursor_unlock(struct fl_cursor_plane *p) {
    __atomic_store_n(&p->busy, 0, __ATOMIC_RELEASE);
}
struct fl_cursor_rect { unsigned x, y, w, h; };

// Surface colors are premultiplied RGBA. The VirtIO scanout is BGRX.
static inline unsigned fl_cursor_channel(unsigned fg, unsigned bg, unsigned inv) {
    unsigned value = (fg & 255) + ((bg & 255) * inv + 127) / 255;
    return value > 255 ? 255 : value;
}
static inline uint32_t fl_cursor_blend(uint32_t fg, uint32_t bg) {
    unsigned inv = 255 - (fg >> 24);
    if (inv == 255)
        return bg;
    return 0xff000000u | (fl_cursor_channel(fg, bg >> 16, inv) << 16) |
           (fl_cursor_channel(fg >> 8, bg >> 8, inv) << 8) |
           fl_cursor_channel(fg >> 16, bg, inv);
}

// Clip using signed wide coordinates, including a negative pointer hotspot.
// Trim transparent padding before compositing or issuing a DMA transfer.
static inline struct fl_cursor_rect fl_cursor_render(const struct fl_cursor_plane *p,
                                                     const uint32_t *primary, uint32_t *tile) {
    struct fl_cursor_rect empty = {0};
    if (!p->active || p->width > FL_CURSOR_SIDE || p->height > FL_CURSOR_SIDE)
        return empty;
    int64_t x = (int64_t)p->x + p->inset_x, y = (int64_t)p->y + p->inset_y;
    int64_t left = x < 0 ? -x : 0, top = y < 0 ? -y : 0;
    int64_t right = x + p->width > FB_WIDTH ? FB_WIDTH - x : p->width;
    int64_t bottom = y + p->height > FB_HEIGHT ? FB_HEIGHT - y : p->height;
    if (left >= right || top >= bottom)
        return empty;
    unsigned x0 = right, y0 = bottom, x1 = 0, y1 = 0;
    for (unsigned row = top; row < bottom; ++row) {
        const uint32_t *line = p->pixels + row * p->width;
        unsigned first = left, last = right;
        while (first < last && !(line[first] >> 24))
            ++first;
        if (first == last)
            continue;
        while (!(line[last - 1] >> 24))
            --last;
        if (first < x0) x0 = first;
        if (last > x1) x1 = last;
        if (row < y0) y0 = row;
        y1 = row + 1;
    }
    if (!x1)
        return empty;
    struct fl_cursor_rect r = {x + x0, y + y0, x1 - x0, y1 - y0};
    for (unsigned row = 0; row < r.h; ++row) {
        const uint32_t *src = p->pixels + (row + y0) * p->width + x0;
        const uint32_t *bg = primary + (r.y + row) * FB_WIDTH + r.x;
        for (unsigned col = 0; col < r.w; ++col)
            tile[row * FB_WIDTH + col] = fl_cursor_blend(src[col], bg[col]);
    }
    return r;
}
