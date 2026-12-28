#pragma once
#include "pacing.h"
#include <stdint.h>
#include <stdbool.h>
#define KERNEL_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6, 6, 0)
#include "../lcdkit-api/display_engine_kernel.h"
#undef LINUX_VERSION_CODE
#undef KERNEL_VERSION
#undef BIT

// lcd_kit_ioctl.h command numbers used directly by the commercial display engine.
enum { PANEL_GET = 0x20, PANEL_SET = 0x21 };
_Static_assert(offsetof(struct display_engine_param, panel_info) == 40, "ARM64 DKMD panel offset");
static inline int panel_ioctl(unsigned cmd, struct display_engine_param *req) {
    if (req->panel_id != DISPLAY_ENGINE_PANEL_INNER)
        return -19;
    // Huawei display_engine_foldable_info_{get,set} leave the data unchanged
    // when the display has no aging statistics (aging_data.support == false).
    if (cmd == PANEL_SET) {
        unsigned writable = DISPLAY_ENGINE_FOLDABLE_INFO | DISPLAY_ENGINE_SAFE_FRAME_RATE;
        if (!req->modules || (req->modules & ~writable))
            return -95;
        if (req->modules & DISPLAY_ENGINE_SAFE_FRAME_RATE)
            return fb_set_floor(guest_fb, req->safe_frame_rate);
        return 0;
    }
    unsigned supported = DISPLAY_ENGINE_PANEL_INFO | DISPLAY_ENGINE_FOLDABLE_INFO |
                         DISPLAY_ENGINE_PPU_ENTRY_RESTRICTION_CONFIG |
                         DISPLAY_ENGINE_PANEL_POWER_OFF_TO_ON;
    if (cmd != PANEL_GET || !req->modules || (req->modules & ~supported))
        return -95;
    if (req->modules & DISPLAY_ENGINE_PANEL_POWER_OFF_TO_ON) {
        // LCDKit queries whether the wakeup originated from AOD. Neither
        // linear scanout backend supports AOD or fake panel-off transitions.
        uint32_t off;
        if (fb_power_word(guest_fb, 8, &off))
            return -95;
        req->panel_power_off_to_on = !off;
    }
    if (req->modules & DISPLAY_ENGINE_PANEL_INFO) {
        // No hardware serial, calibration or local high brightness mode.
        req->panel_info = (struct display_engine_panel_info){
            .width = FB_WIDTH, .height = FB_HEIGHT, .panel_name = "Zircon scanout"};
    }
    if (req->modules & DISPLAY_ENGINE_PPU_ENTRY_RESTRICTION_CONFIG) {
        // Full-frame scanout only. The minimum update spans all rows.
        req->ppu_entry_restriction_config =
            (struct display_engine_ppu_entry_restriction_config){.minimum_limit_rows = FB_HEIGHT};
    }
    return 0;
}
