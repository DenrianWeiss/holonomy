// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Opt-in for a physical board capture backend only. Never include from the
// virtual scanout path. Callers must supply a separate screenshot buffer.
#include <math.h>
#include <stdint.h>
#include <stddef.h>
#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif

// Model an SDR backlight as a linear-light multiplier. Multiplying the
// encoded sRGB bytes would apply the display transfer curve a second time.
// Each scanout worker owns its LUT. The zero-initialized LUT is level zero.
static inline const uint8_t *fb_backlight_lut(uint32_t level) {
    static _Thread_local uint8_t lut[256];
    static _Thread_local uint32_t current;
    if (level != current) {
        for (unsigned i = 0; i < 256; ++i) {
            double s = i / 255.0;
            double y = s <= 0.04045 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4);
            y *= level / 255.0;
            s = y <= 0.0031308 ? 12.92 * y : 1.055 * pow(y, 1.0 / 2.4) - 0.055;
            lut[i] = (uint8_t)(s * 255.0 + 0.5);
        }
        current = level;
    }
    return lut;
}

static inline uint32_t fb_backlight_pixel(uint32_t p, const uint8_t *lut) {
    return (p & 0xff000000u) | (lut[(p >> 16) & 255] << 16)
           | (lut[(p >> 8) & 255] << 8) | lut[p & 255];
}

static inline uint32_t fb_scale_pixel(uint32_t p, uint32_t level) {
    return fb_backlight_pixel(p, fb_backlight_lut(level));
}

#if defined(__aarch64__) && defined(__ARM_NEON)
// Each TBL/TBX covers 64 entries. Unsigned byte subtraction wraps, so
// exactly one of the four regions accepts each lane. TBX retains prior
// results when its own index is out of range.
static inline uint8x16_t fb_lookup16(uint8x16_t v, uint8x16x4_t a, uint8x16x4_t b,
                                     uint8x16x4_t c, uint8x16x4_t d) {
    uint8x16_t y = vqtbl4q_u8(a, v);
    y = vqtbx4q_u8(y, b, vsubq_u8(v, vdupq_n_u8(64)));
    y = vqtbx4q_u8(y, c, vsubq_u8(v, vdupq_n_u8(128)));
    return vqtbx4q_u8(y, d, vsubq_u8(v, vdupq_n_u8(192)));
}
#endif

// Read the compositor's pixels once, writing a separate scanout resource.
// Leave the X/alpha byte untouched. Handle short rows and tails exactly.
static inline void fb_backlight_copy(uint32_t *dst, const uint32_t *src,
                                     size_t pixels, const uint8_t *lut) {
#if defined(__aarch64__) && defined(__ARM_NEON)
    uint8x16x4_t a = vld1q_u8_x4(lut), b = vld1q_u8_x4(lut + 64);
    uint8x16x4_t c = vld1q_u8_x4(lut + 128), d = vld1q_u8_x4(lut + 192);
    while (pixels >= 16) {
        uint8x16x4_t v = vld4q_u8((const uint8_t *)src);
        for (unsigned i = 0; i < 3; ++i)
            v.val[i] = fb_lookup16(v.val[i], a, b, c, d);
        vst4q_u8((uint8_t *)dst, v);
        pixels -= 16;
        src += 16;
        dst += 16;
    }
#endif
    for (size_t i = 0; i < pixels; ++i)
        dst[i] = fb_backlight_pixel(src[i], lut);
}
