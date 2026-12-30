// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "pacing.h"
#include "fbdev.h"
#include "dkmd-product.h"
#include <string.h>

// ARM64 VOL_AL00 linux-6.6-lts include/platform_include/display/dkmd/
// dkmd_dpu.h, dkmd_user_panel_info.h, dpu_format.h. Keep the guest wire
// layout independent of host bitfields and the kernel's private pointers.
// An installed board provider owns the entire fb ioctl namespace. It must
// copy guest arguments via uaccess and return Linux errors as-is.
long fl_board_fb_ioctl(zx_handle_t scanout, unsigned long cmd, uintptr_t guest_arg)
    __attribute__((weak));

#define FL_DISP_GET_PRODUCT_CONFIG 0x83804413u
#define FL_DISP_GET_HDR_MEAN 0x80044414u
#define FL_DISP_GET_ALSC_INFO 0x80104415u
#define FL_DISP_GET_HDR_STATISTIC 0x85044420u
struct fl_dpu_alsc { uint32_t enabled, address, size, bl_update; };
_Static_assert(sizeof(struct fl_dpu_alsc) == 16 &&
               offsetof(struct fl_dpu_alsc, bl_update) == 12, "DKMD ALSC ABI");
#define FL_DISP_GET_PRODUCT_EXT_CONFIG 0x80284424u
#define FL_DISP_SAFE_FRM_RATE 0x4004441au
#define FL_DISP_DEVICE_IOBLANK 0x40044421u
#define FL_DISP_GET_PANEL_POWER_STATUS 0x8004442fu
#define FL_DISP_PRESENT 0x44384411u
#define FL_VFB_PRESENT 0xc0204411u
#define FL_DISP_CREATE_FENCE 0xc0184410u
#define FL_DISP_RELEASE_FENCE 0x4004441bu
#define FL_SYNC_IOC_FILE_INFO 0xc0383e04u
#define FL_SYNC_IOC_MERGE 0xc0303e03u
struct fl_disp_present_fence {
    int32_t fence_fd;
    uint32_t pad;
    uint64_t fence_pt;
    uint32_t present_client_index, tail_pad;
};
struct fl_sync_file_info {
    char name[32];
    int32_t status;
    uint32_t flags, num_fences, pad;
    uint64_t sync_fence_info;
};
struct fl_sync_fence_info {
    char obj_name[32], driver_name[32];
    int32_t status;
    uint32_t flags;
    uint64_t timestamp_ns;
};
struct fl_sync_merge_data {
    char name[32];
    int32_t fd2, fence;
    uint32_t flags, pad;
};
_Static_assert(sizeof(struct fl_disp_present_fence) == 24 &&
               offsetof(struct fl_disp_present_fence, fence_pt) == 8 &&
               sizeof(struct fl_sync_file_info) == 56 &&
               offsetof(struct fl_sync_file_info, num_fences) == 40 &&
               offsetof(struct fl_sync_file_info, sync_fence_info) == 48 &&
               sizeof(struct fl_sync_fence_info) == 80 &&
               offsetof(struct fl_sync_fence_info, status) == 64 &&
               sizeof(struct fl_sync_merge_data) == 48 &&
               offsetof(struct fl_sync_merge_data, fence) == 36, "DKMD and sync fence ABI");
int fl_fence_eventfd_create(uint64_t initial, uint64_t *pt_out);
int fl_fence_acquire_ready(int fd);
int fl_fence_present_create(uint64_t *point);
int fl_fence_present_begin(uint64_t point);
void fl_fence_present_end(int fd, int copied);
int fl_fence_present_cancel(int fd);
// Commercial libdisplay_composer_vdi_impl.z.so VirtualFbDevice::Present
// (0xc1510) copies the first four words of the DKMD layer, up to one layer.
// A negative returned fence denotes synchronous consumption (0xc15ec).
struct fl_vfb_frame {
    uint32_t index, scene, count;
    int32_t fd, acquire;
    uint32_t format, stride;
    int32_t out_fence;
};
_Static_assert(sizeof(struct fl_vfb_frame) == 32 &&
               offsetof(struct fl_vfb_frame, fd) == 12 &&
               offsetof(struct fl_vfb_frame, out_fence) == 28, "virtual fb frame ABI");
#define FL_DISP_GET_DP_HDMI_LINK_INFO 0x40104423u
#define FL_DISP_SET_HDR_CONFIG 0x40184433u
struct fl_dpu_link { uint16_t length; uint8_t pad[6]; uint64_t edid; };
struct fl_dpu_hdr { struct { uint32_t item; uint8_t value, pad[3]; } config[3]; };
_Static_assert(sizeof(struct fl_dpu_link) == 16 && sizeof(struct fl_dpu_hdr) == 24,
               "DKMD EDID and HDR ABI");

// DKMD sends HDR policy to the panel sensorhub. Our SDR-only scanout
// supports a disabled photo/metadata path and never interpolates tones.
static inline int fl_dpu_hdr_policy(const struct fl_dpu_hdr *hdr) {
    int needs_hdr = 0;
    for (unsigned i = 0; i < 3; ++i) {
        if (hdr->config[i].item > 2 || hdr->config[i].value > 1)
            return -22;
        if (hdr->config[i].item && hdr->config[i].value)
            needs_hdr = 1;
    }
    return needs_hdr ? -95 : 0;
}

static inline int fl_dpu_has_cursor(zx_handle_t fb) {
    uint32_t cap;
    return !fb_power_word(fb, FL_CURSOR_CAP, &cap) && cap == FL_CURSOR_MAGIC;
}

static inline int fl_dpu_product_get(zx_handle_t fb, struct fl_dpu_product *p) {
    uint64_t size;
    if (zx_vmo_get_size(fb, &size) || size < FB_BYTES)
        return -19;
    uint8_t edid[FB_EDID_MAX];
    uint32_t length = 0;
    if (size == FL_SCANOUT_BYTES &&
        (fb_power_word(fb, FB_EDID_LENGTH, &length) || length > sizeof edid ||
         (length && zx_vmo_read(fb, edid, FB_BYTES + FB_EDID_DATA, length))))
        return -5;
    uint32_t hz = fb_refresh_hz(fb);
    int rc = fl_dpu_primary(p, FB_WIDTH, FB_HEIGHT, hz, edid, length);
    if (rc)
        return rc;
    // The IOSurface window has only one plane. Let RenderService draw
    // the cursor there. The QEMU-only backend still has a separate plane.
#if FL_HOST_DISPLAY
    p->cursor = 0;
#else
    p->cursor = size == FL_SCANOUT_BYTES && fl_dpu_has_cursor(fb);
#endif
    // dkmd_dpu.h master_hline_info. The VDI derives active time from
    // yres * hline_time / lane_byte_clk, rejecting clocks below 1 kHz.
    p->porch[0] = fb_mode_timing(hz, p->legacy_porch);
    p->porch[1] = hz;
    p->porch[2] = FB_WIDTH + p->legacy_porch[0] + p->legacy_porch[1] + p->legacy_porch[2];
    return 0;
}

struct fl_dpu_layer { int32_t fd, acquire; uint32_t format, stride, secure; };
struct fl_dpu_frame {
    int32_t scene;
    uint32_t pad0;
    uint64_t cmdlist;
    uint32_t count;
    int32_t protected_wch;
    struct fl_dpu_layer layers[32];
    int32_t out_fence;
    uint32_t index, hz, effect_count, effect_data[22];
    struct { int32_t x, y; uint32_t w, h; } rect, dirty[5];
    int32_t dirty_count;
    uint32_t refresh[12], pad1, dvfs[12], async_mode, tui, alsc;
    uint32_t pad2;
    uint64_t fence_pt;
    uint32_t ppc, hdr, flags, writeback;
    uint64_t forbid_partial, frame_id, request_time;
    uint32_t time_type, tunnel_count, tunnel_layer;
    uint8_t pq[30], pad3[6];
};
_Static_assert(sizeof(struct fl_dpu_frame) == 1080 &&
               offsetof(struct fl_dpu_frame, layers) == 24 &&
               offsetof(struct fl_dpu_frame, rect) == 768 &&
               offsetof(struct fl_dpu_frame, fence_pt) == 984, "DKMD frame ABI");

static inline int fl_vfb_expand(const struct fl_vfb_frame *in, struct fl_dpu_frame *frame) {
    if (in->count != 1 || in->scene != 0xff)
        return -22;
    memset(frame, 0, sizeof *frame);
    frame->index = in->index;
    frame->count = 1;
    frame->rect.w = FB_WIDTH;
    frame->rect.h = FB_HEIGHT;
    frame->layers[0] = (struct fl_dpu_layer){in->fd, in->acquire, in->format, in->stride, 0};
    return 0;
}

// Without a DPU command processor the software backend can only consume
// a precomposed linear full-screen surface. Reject transforms, protected
// content, outstanding fences and postprocessing before touching scanout.
static inline int fl_dpu_linear(const struct fl_dpu_frame *f, size_t bytes) {
    const struct fl_dpu_layer *l = f->layers;
    if (f->scene || f->count != 1 || f->cmdlist || f->effect_count || f->async_mode ||
        f->tui || f->alsc || f->hdr || f->flags || f->writeback || f->fence_pt ||
        f->ppc || f->refresh[0] || f->tunnel_layer || f->tunnel_count || l->acquire >= 0)
        return -95;
    if (l->secure)
        return -13;
    if (f->rect.x || f->rect.y || f->rect.w != FB_WIDTH || f->rect.h != FB_HEIGHT ||
        f->dirty_count < 0 || f->dirty_count > 5 || l->stride < FB_WIDTH * 4 || l->stride % 4 ||
        (uint64_t)(FB_HEIGHT - 1) * l->stride + FB_WIDTH * 4 > bytes)
        return -22;
    // This backend has no panel partial-update mode. The source must
    // still hold a complete frame. Validate damage hints and refresh the
    // whole image so a first present or a changed buffer is self-contained.
    for (int i = 0; i < f->dirty_count; ++i) {
        if (f->dirty[i].x < 0 || f->dirty[i].y < 0 ||
            !f->dirty[i].w || !f->dirty[i].h ||
            (uint64_t)f->dirty[i].x + f->dirty[i].w > FB_WIDTH ||
            (uint64_t)f->dirty[i].y + f->dirty[i].h > FB_HEIGHT)
            return -22;
    }
    if (l->format == 5 || l->format == 6) // DPU_FMT_RGBX_8888, RGBA
        return 1;
    if (l->format == 12 || l->format == 13) // DPU_FMT_BGRX_8888, BGRA
        return 0;
    return -95;
}

// An online FbDevice::Present (0x44384411) carries the preconfigured online
// scene and a kernel cmdlist/fence point even when the single layer is a
// client-composed linear buffer. Software scanout consumes that layer without
// interpreting the cmdlist; acquire-fence readiness is checked by the caller.
static inline int fl_dpu_linear_online(const struct fl_dpu_frame *f, size_t bytes) {
    const struct fl_dpu_layer *l = f->layers;
    if (f->count != 1 || f->effect_count || f->async_mode || f->tui || f->alsc ||
        f->hdr || f->writeback || f->tunnel_layer || f->tunnel_count)
        return -95;
    if (l->secure)
        return -13;
    if (f->rect.x || f->rect.y || f->rect.w != FB_WIDTH || f->rect.h != FB_HEIGHT ||
        f->dirty_count < 0 || f->dirty_count > 5 || l->stride < FB_WIDTH * 4 || l->stride % 4 ||
        (uint64_t)(FB_HEIGHT - 1) * l->stride + FB_WIDTH * 4 > bytes)
        return -22;
    for (int i = 0; i < f->dirty_count; ++i) {
        if (f->dirty[i].x < 0 || f->dirty[i].y < 0 ||
            !f->dirty[i].w || !f->dirty[i].h ||
            (uint64_t)f->dirty[i].x + f->dirty[i].w > FB_WIDTH ||
            (uint64_t)f->dirty[i].y + f->dirty[i].h > FB_HEIGHT)
            return -22;
    }
    if (l->format == 5 || l->format == 6)
        return 1;
    if (l->format == 12 || l->format == 13)
        return 0;
    return -95;
}
