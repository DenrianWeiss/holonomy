// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "ramfb.h"
#include "refresh.h"
#include "edid.h"
#include <stdint.h>
#include <zircon/syscalls.h>

#include "cursor.h"
// Software refresh reserves a supervisor-only control page and cursor plane.
// The pixel mapping, fbdev I/O and device DMA end before this page.
#define FL_SCANOUT_BYTES (FL_CURSOR_OFFSET + FL_CURSOR_STORAGE)
_Static_assert(!(FB_BYTES % 4096), "pixel mapping must end on a page boundary");
enum { FB_IDLE_HZ = 30, FB_MAX_HZ = 120 };

// Only software-paced backends expose these words. Keep guest mappings
// and device DMA confined to FB_BYTES. Firmware RAMFB cannot be blanked.
static inline int fb_request_blank(zx_handle_t fb, unsigned mode) {
    uint64_t size;
    if (zx_vmo_get_size(fb, &size))
        return -9;
    if (size != FL_SCANOUT_BYTES)
        return -95;
    if (mode > 4)
        return -22;
    uint32_t off = !!mode;
    return zx_vmo_write(fb, &off, FB_BYTES + 4, sizeof off) ? -5 : 0;
}

static inline int fb_power_word(zx_handle_t fb, unsigned offset, uint32_t *off) {
    return zx_vmo_read(fb, off, FB_BYTES + offset, sizeof *off) ? -5 : 0;
}

// Inverse brightness keeps the zero-initialized page at full intensity.
static inline int fb_light(zx_handle_t fb, uint32_t *level) {
    uint32_t dim;
    if (fb_power_word(fb, 12, &dim) || dim > 255)
        return -5;
    *level = 255 - dim;
    return 0;
}
static inline int fb_set_light(zx_handle_t fb, uint32_t level) {
    if (level > 255)
        return -22;
    uint32_t dim = 255 - level, enabled;
    if (fb_power_word(fb, 16, &enabled) || !enabled)
        return -95;
    return zx_vmo_write(fb, &dim, FB_BYTES + 12, sizeof dim) ? -5 : 0;
}
static inline int fb_power_applied(zx_handle_t fb, uint32_t off) {
    return zx_vmo_write(fb, &off, FB_BYTES + 8, sizeof off) ? -5 : 0;
}

static inline int fb_set_floor(zx_handle_t fb, uint32_t hz) {
    uint64_t size;
    if (zx_vmo_get_size(fb, &size))
        return -9;
    if (size != FL_SCANOUT_BYTES || hz > FB_MAX_HZ)
        return -95;
    // DKMD keeps the previous full-panel limit when only partial mode changes.
    if (!hz)
        return 0;
    return zx_vmo_write(fb, &hz, FB_BYTES, sizeof hz) ? -5 : 0;
}

static inline unsigned fb_refresh_hz(zx_handle_t fb) {
    uint32_t hz;
    if (zx_vmo_read(fb, &hz, FB_BYTES, sizeof hz) || hz < FB_IDLE_HZ || hz > FB_MAX_HZ)
        return FB_IDLE_HZ;
    return hz;
}

static inline zx_time_t fb_next_refresh(zx_handle_t fb, zx_time_t last) {
    unsigned hz = fb_refresh_hz(fb);
    return fb_deadline(last, zx_clock_get_monotonic(), hz);
}

// The control page is shared only by supervisors and the scanout owner.
// A software vblank is a completed, unblanked presentation. No timer
// fabricates an event while the backend is stalled or the panel is off.
enum {
    FB_VSYNC_ENABLE = 20, FB_VSYNC_NS = 24, FB_FRAME_COUNT = 32,
    FB_EDID_LENGTH = 36, FB_DIRECT = 40, FB_EDID_DATA = 64
};
// A completed copy can wake scanout without advancing the panel clock.
#define FB_READY_SIGNAL ZX_USER_SIGNAL_5
#define FB_VSYNC_SIGNAL ZX_USER_SIGNAL_6
static inline int fb_vsync_enable(zx_handle_t fb, uint32_t enabled) {
    uint64_t size;
    if (zx_vmo_get_size(fb, &size) || size != FL_SCANOUT_BYTES)
        return -95;
    if (enabled > 1)
        return -22;
    return zx_vmo_write(fb, &enabled, FB_BYTES + FB_VSYNC_ENABLE, sizeof enabled) ? -5 : 0;
}
static inline int fb_vsync_time(zx_handle_t fb, zx_time_t *stamp) {
    return zx_vmo_read(fb, stamp, FB_BYTES + FB_VSYNC_NS, sizeof *stamp) ? -5 : 0;
}
static inline int fb_vsync_publish(zx_handle_t fb) {
    zx_time_t stamp = zx_clock_get_monotonic();
    uint32_t enabled;
    if (zx_vmo_write(fb, &stamp, FB_BYTES + FB_VSYNC_NS, sizeof stamp) ||
        fb_power_word(fb, FB_VSYNC_ENABLE, &enabled))
        return -5;
    return enabled && zx_object_signal(fb, 0, FB_VSYNC_SIGNAL) ? -5 : 0;
}
