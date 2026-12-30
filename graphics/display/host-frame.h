// SPDX-License-Identifier: MIT
#pragma once
#include "host-damage.h"
// The control page is never mapped into the Linux application. Only publish
// a host generation after the validated scanout selects the same DMA object.
struct fl_host_frame { uint64_t koid; uint32_t token, frame; };
enum { FL_HOST_CURRENT = 1024, FL_HOST_SLOTS = 1088, FL_HOST_COUNT = 128 };
_Static_assert(FL_HOST_SLOTS + FL_HOST_COUNT*sizeof(struct fl_host_frame) <= 4096, "display mailbox");
static inline size_t fl_host_offset(uint64_t koid) {
    return FB_BYTES + FL_HOST_SLOTS + (koid%FL_HOST_COUNT)*sizeof(struct fl_host_frame);
}

// A producer may keep a writable alias to the buffer. Matching tokens
// alone cannot certify an unchanged CPU scanout. Check all four channels.
struct fl_host_selection {
    struct fl_host_frame image;
    uint32_t unchanged;
    struct fl_host_damage damage;
};
_Static_assert(FL_HOST_CURRENT + sizeof(struct fl_host_selection) <= FL_HOST_SLOTS, "selection fits");
static inline int fl_host_same(struct fl_host_frame a, struct fl_host_frame b,
                               const uint32_t *src, const uint32_t *dst, size_t count) {
    if (!a.token || a.token != b.token || !a.koid || a.koid != b.koid ||
        a.frame != b.frame + 1u) return 0;
    uint32_t diff = 0;
    for (size_t i = 0; i < count; ++i) {
        uint32_t c = src[i];
        diff |= dst[i] ^ ((c & 0xff00ff00u) | ((c & 255u) << 16) | ((c >> 16) & 255u));
    }
    return !diff;
}

static inline int fl_host_reuse(struct fl_host_selection f, uint32_t visible,
                                uint32_t last, uint32_t frame) {
    return visible && f.unchanged && f.image.frame == frame && frame == last+1u &&
           f.image.token == visible && f.image.koid;
}
