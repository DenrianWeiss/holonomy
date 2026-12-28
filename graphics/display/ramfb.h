#pragma once
#include <stddef.h>
#include <zircon/types.h>
#if defined(FL_GUIDE_DISPLAY) && FL_GUIDE_DISPLAY
#define FB_WIDTH 2560u
#define FB_HEIGHT 1440u
#define FB_TAG "2560x1440"
#define FB_FRAGMENTS "3686400"
#else
#define FB_TAG "1024x600"
#define FB_FRAGMENTS "614400"
#define FB_WIDTH 1024u
#define FB_HEIGHT 600u
#endif
#define FB_BYTES (FB_WIDTH * FB_HEIGHT * 4u)
extern zx_handle_t guest_fb;
int display_start(zx_handle_t mmio, zx_handle_t bti);
void fl_console_init(int first);
void fb_claim(void);
void fb_direct_claim(void);
void fb_listen(void);
void console_write(const char *s, size_t n);
