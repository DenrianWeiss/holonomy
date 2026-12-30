// SPDX-License-Identifier: MIT
#pragma once
// Producer and consumer share this record in the supervisor control page.
// Empty damage still represents a real presentation to the compositor.
struct fl_host_damage {
    uint32_t previous, left, top, right, bottom;
};

// Read each source pixel once. Compare the final BGRX values (including
// the high byte), never rely on an application's damage claim.
static inline void fl_host_repair_row(struct fl_host_damage *d, unsigned y,
                                      const uint32_t *src, uint32_t *dst, unsigned width) {
    unsigned x = 0;
    for (; x + 64 <= width; x += 64) {
        uint32_t pixels[64], diff = 0;
        for (unsigned i = 0; i < 64; ++i) {
            uint32_t c = src[x+i];
            pixels[i] = (c & 0xff00ff00u) | ((c & 255u) << 16) | ((c >> 16) & 255u);
            diff |= pixels[i] ^ dst[x+i];
        }
        if (!diff) continue;
        __builtin_memcpy(dst+x, pixels, sizeof pixels);
        if (!d->right) d->left = x, d->top = y;
        if (x < d->left) d->left = x;
        if (x+64 > d->right) d->right = x+64;
        d->bottom = y+1;
    }
    for (; x < width; ++x) {
        uint32_t c = src[x];
        uint32_t p = (c & 0xff00ff00u) | ((c & 255u) << 16) | ((c >> 16) & 255u);
        if (p == dst[x]) continue;
        dst[x] = p;
        if (!d->right) d->left = x, d->top = y;
        if (x < d->left) d->left = x;
        if (x+1 > d->right) d->right = x+1;
        d->bottom = y+1;
    }
}

static inline int fl_host_damage_valid(struct fl_host_damage d, unsigned visible,
                                       unsigned width, unsigned height) {
    if (!visible || d.previous != visible) return 0;
    if (!(d.left | d.right | d.top | d.bottom)) return 1;
    return d.left < d.right && d.top < d.bottom && d.right <= width && d.bottom <= height;
}
