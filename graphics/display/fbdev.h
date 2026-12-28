#pragma once
#include "ramfb.h"
#include <stdint.h>

// ARM64 Linux include/uapi/linux/fb.h. Never expose host physical addresses.
struct fl_fb_field {
    uint32_t offset, length, msb_right;
};
struct fl_fb_var {
    uint32_t width, height, virtual_width, virtual_height, x, y, bits, gray;
    struct fl_fb_field red, green, blue, alpha;
    uint32_t nonstd, activate, height_mm, width_mm, timing[16];
};
struct fl_fb_fix {
    char id[16];
    uint64_t start;
    uint32_t bytes, type, aux, visual;
    uint16_t xpan, ypan, wrap;
    uint32_t stride;
    uint64_t mmio;
    uint32_t mmio_len, accel;
    uint16_t caps, reserved[2];
};
_Static_assert(sizeof(struct fl_fb_var) == 160, "fb_var_screeninfo");
_Static_assert(sizeof(struct fl_fb_fix) == 80 && offsetof(struct fl_fb_fix, stride) == 48,
               "fb_fix_screeninfo");
static const struct fl_fb_var fb_var = {FB_WIDTH, FB_HEIGHT, FB_WIDTH,   FB_HEIGHT,  0,         0,
                                        32,       0,         {16, 8, 0}, {8, 8, 0},  {0, 8, 0}, {0},
                                        0,        0,         95,         163,
                                        {0, 104, 24, 20, 5, 40, 10, 0}};
// The software display advances one pixel per clock, including blanking.
// Keep the legacy fb var and both DKMD queries on the same active mode.
static inline uint32_t fb_mode_timing(uint32_t hz, uint32_t porch[6]) {
    const uint32_t *t = fb_var.timing;
    porch[0] = t[2]; // front, back, sync in pixels
    porch[1] = t[1];
    porch[2] = t[5];
    porch[3] = t[4]; // front, back, sync in lines
    porch[4] = t[3];
    porch[5] = t[6];
    return (FB_WIDTH + t[1] + t[2] + t[5]) * (FB_HEIGHT + t[3] + t[4] + t[6]) * hz;
}
static const struct fl_fb_fix fb_fix = {
    .id = "zircon", .bytes = FB_BYTES, .visual = 2, .stride = FB_WIDTH * 4};
static inline int fb_range(uint64_t offset, size_t n) {
    return n && offset < FB_BYTES && n <= FB_BYTES - offset;
}
