// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <string.h>
// Each connector has its own ownership and mode. Only the built-in panel
// is wired to the virtual scanout. Board callbacks receive the full path.
#define FL_GFX_ROOT(name) "/sys/devices/virtual/gfx_" name
#define FL_GFX_PORT(name) FL_GFX_ROOT(name) "/gfx_" name
#define FL_GFX_PATHS(D,R,W,name) \
    D(FL_GFX_ROOT(name)) D(FL_GFX_PORT(name)) \
    R(FL_GFX_PORT(name) "/comp_frame_index") W(FL_GFX_PORT(name) "/vsync_enable") \
    R(FL_GFX_PORT(name) "/vsync_event") R(FL_GFX_PORT(name) "/vsync_timestamp") \
    W(FL_GFX_PORT(name) "/brightness") R(FL_GFX_PORT(name) "/max_brightness")
#define FL_GFX_PREFIX "/sys/devices/virtual/gfx_"
static inline int fl_panel_disconnected(const char *path) {
    return !strncmp(path, FL_GFX_PREFIX, sizeof FL_GFX_PREFIX - 1) &&
           strncmp(path, FL_GFX_PORT("builtin") "/", sizeof FL_GFX_PORT("builtin"));
}

#define FL_LED_PATHS(D,R,W,color) \
    D("/sys/class/leds/" color) \
    W("/sys/class/leds/" color "/brightness") R("/sys/class/leds/" color "/max_brightness") \
    W("/sys/class/leds/" color "/delay_on") W("/sys/class/leds/" color "/delay_off")
#define FL_PANEL_PATHS(D,R,W) \
    FL_GFX_PATHS(D,R,W,"builtin") \
    FL_GFX_PATHS(D,R,W,"dp") \
    FL_GFX_PATHS(D,R,W,"dp1") \
    FL_GFX_PATHS(D,R,W,"dp2") \
    FL_GFX_PATHS(D,R,W,"dp3") \
    FL_GFX_PATHS(D,R,W,"dp4") \
    FL_GFX_PATHS(D,R,W,"dp5") \
    FL_GFX_PATHS(D,R,W,"hdmi") \
    FL_GFX_PATHS(D,R,W,"mipi") \
    W(FL_GFX_PORT("builtin") "/dfr_target_frame_rate") R(FL_GFX_PORT("builtin") "/dfr_real_frame_rate") \
    D("/sys/class") D("/sys/class/leds") \
    FL_LED_PATHS(D,R,W,"red") FL_LED_PATHS(D,R,W,"green") FL_LED_PATHS(D,R,W,"blue") \
    D("/sys/class/backlight") D("/sys/class/backlight/backlight") \
    W("/sys/class/backlight/backlight/brightness") R("/sys/class/backlight/backlight/actual_brightness") \
    R("/sys/class/backlight/backlight/max_brightness") W("/sys/class/backlight/backlight/bl_power") \
    D("/sys/devices/virtual/graphics") D("/sys/class/graphics") D("/sys/class/graphics/fb0") \
    R("/sys/class/graphics/fb0/comp_frame_index") W("/sys/class/graphics/fb0/vsync_enable") \
    R("/sys/class/graphics/fb0/vsync_event") R("/sys/class/graphics/fb0/vsync_timestamp") \
    W("/sys/class/graphics/fb0/brightness") R("/sys/class/graphics/fb0/max_brightness") \
    W("/sys/class/graphics/fb0/dfr_target_frame_rate") R("/sys/class/graphics/fb0/dfr_real_frame_rate") \
    R("/sys/class/graphics/fb0/name") R("/sys/class/graphics/fb0/lcd_model") \
    R("/sys/class/graphics/fb0/virtual_size") R("/sys/class/graphics/fb0/bits_per_pixel") \
    R("/sys/class/graphics/fb0/stride") W("/sys/class/graphics/fb0/blank")
// Real panels may supply raw sysfs show/store callbacks. Return a byte
// count or Linux errno. No software retry if the board handles this class.
long fl_board_panel_attr(const char *, int, char *, size_t) __attribute__((weak));
