// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "edid.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct fl_dpu_product {
    uint32_t width, sub_width[4], height, xres, yres, sub_height[4];
    int32_t interface_type;
    uint32_t pad0;
    uint64_t drv_feature;
    uint16_t display_count;
    uint8_t split_mode, split_count;
    uint16_t split_ratio[4];
    uint32_t pad1;
    uint64_t features;
    uint32_t fold_info, dim_count;
    struct { int32_t w, h; uint32_t link_id; } dim[4], sub_dim[4][4];
    uint32_t fps_count, fps[20], fps_longv;
    uint32_t color_count, colors[5];
    uint8_t has_edid, edid[10], pad2;
    uint32_t dsc[2], spr[4], user_panel[14], ppu[7];
    uint32_t scene_count, scenes[4], pad3;
    uint64_t opr_policy;
    uint8_t compose_policy, user_policy, initial_status, color_mode;
    uint32_t dfr, ppc[7][5], ppc_count, porch[19], legacy_porch[6];
    uint32_t primary, effect, transport, cursor, dbuf_discount, pq, split_node, msr;
    uint8_t timing, filter_timing, pad4[2];
    uint32_t tunnels, pad5;
};
struct fl_dpu_ext { uint32_t dfr, dsc, width, height, porch[6]; };
_Static_assert(sizeof(struct fl_dpu_product) == 896 &&
               offsetof(struct fl_dpu_product, drv_feature) == 56 &&
               offsetof(struct fl_dpu_product, fps_count) == 336 &&
               offsetof(struct fl_dpu_product, scene_count) == 568 &&
               offsetof(struct fl_dpu_product, compose_policy) == 600 &&
               offsetof(struct fl_dpu_product, porch) == 752 &&
               offsetof(struct fl_dpu_product, legacy_porch) == 828 &&
               offsetof(struct fl_dpu_product, primary) == 852 &&
               sizeof(struct fl_dpu_ext) == 40, "DKMD panel ABI");

// VOL_AL00 dpu_fb.c sets these four fields for /dev/graphics/fb0,
// irrespective of the scanout backend. The commercial composer excludes
// DRV_VIRTUAL_FB (3) from built-in display connection at 0xe5110.
enum { FL_DRV_FB = 0, FL_DRV_CONNECTED = 1u << 5 };
static inline int fl_dpu_primary(struct fl_dpu_product *p, uint32_t w, uint32_t h,
                                 uint32_t hz, const uint8_t *edid, uint32_t length) {
    if (!w || !h || !hz || w > INT32_MAX || h > INT32_MAX)
        return -22;
    if (length && (!edid || length > FB_EDID_MAX || fb_edid_length(edid, length) != length))
        return -5;
    memset(p, 0, sizeof *p);
    p->drv_feature = FL_DRV_CONNECTED | FL_DRV_FB;
    // Real dpu_connector.c uses DEFAULT_OPR_MASK when DTS omits opr_policy and
    // dpu_fb_get_product_config passes pinfo->opr_policy into product_config.
    p->opr_policy = UINT64_MAX;
#if FL_HOST_DISPLAY && FL_ONLINE_SCANOUT
    // PhyDevice::GetComposePolicy reads byte 600. Zero keeps the VDI's
    // client-only default. Allow online validation with client fallback.
    // Mixed and offline paths would require additional composition support.
    enum { CLIENT_ONLY = 1u << 0, ALL_ONLINE = 1u << 2 };
    p->compose_policy = CLIENT_ONLY | ALL_ONLINE;
#endif
    // dkmd_panel_set_dsc_param reports the pass-through dimensions with IFBC off.
    p->dsc[0] = w;
    p->dsc[1] = h;
    // Fall back to a 160 dpi panel when EDID has no physical size.
    p->width = ((uint64_t)w * 254 + 800) / 1600;
    p->height = ((uint64_t)h * 254 + 800) / 1600;
    if (length) {
        if (edid[21] && edid[22]) {
            p->width = edid[21] * 10;
            p->height = edid[22] * 10;
        }
        memcpy(p->edid, edid + 25, sizeof p->edid);
        p->has_edid = 1;
    }
    p->display_count = p->split_count = p->scene_count = p->primary = 1;
    p->dim_count = 1;
    p->dim[0].w = p->xres = w;
    p->dim[0].h = p->yres = h;
    p->fps_count = 1;
    p->fps[0] = hz;
    p->color_count = 2;
    p->colors[1] = p->color_mode = 7; // native and sRGB
    return 0;
}
