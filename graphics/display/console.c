// Optional scanout of PID 1's own console messages on a dedicated console surface.
// ASCII 5x7 glyphs, columns from left to right, low bit first.
#include "ramfb.h"
#include "pacing.h"
#include "hub.h"
#include <string.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
zx_handle_t guest_fb;
static const unsigned char glyphs[96][5] = {[1] = {0, 0, 95},
                                            [2] = {0, 7, 0, 7},
                                            [3] = {20, 127, 20, 127, 20},
                                            [4] = {36, 42, 127, 42, 18},
                                            [5] = {99, 19, 8, 100, 99},
                                            [6] = {54, 73, 85, 34, 80},
                                            [7] = {0, 0, 7},
                                            [8] = {0, 28, 34, 65},
                                            [9] = {0, 65, 34, 28},
                                            [10] = {20, 8, 62, 8, 20},
                                            [11] = {8, 8, 62, 8, 8},
                                            [12] = {0, 64, 32},
                                            [13] = {8, 8, 8, 8, 8},
                                            [14] = {0, 96, 96},
                                            [15] = {64, 48, 8, 6, 1},
                                            [16] = {62, 81, 73, 69, 62},
                                            {0, 66, 127, 64},
                                            {98, 81, 73, 73, 70},
                                            {34, 65, 73, 73, 54},
                                            {24, 20, 18, 127, 16},
                                            {39, 69, 69, 69, 57},
                                            {60, 74, 73, 73, 48},
                                            {1, 113, 9, 5, 3},
                                            {54, 73, 73, 73, 54},
                                            {6, 73, 73, 41, 30},
                                            [26] = {0, 54, 54},
                                            {0, 64, 54},
                                            {8, 20, 34, 65},
                                            {20, 20, 20, 20, 20},
                                            {65, 34, 20, 8},
                                            {2, 1, 81, 9, 6},
                                            [32] = {62, 65, 93, 85, 30},
                                            {126, 9, 9, 9, 126},
                                            {127, 73, 73, 73, 54},
                                            {62, 65, 65, 65, 34},
                                            {127, 65, 65, 34, 28},
                                            {127, 73, 73, 73, 65},
                                            {127, 9, 9, 9, 1},
                                            {62, 65, 73, 73, 122},
                                            {127, 8, 8, 8, 127},
                                            {0, 65, 127, 65},
                                            {32, 64, 65, 63, 1},
                                            {127, 8, 20, 34, 65},
                                            {127, 64, 64, 64, 64},
                                            {127, 2, 12, 2, 127},
                                            {127, 4, 8, 16, 127},
                                            {62, 65, 65, 65, 62},
                                            {127, 9, 9, 9, 6},
                                            {62, 65, 81, 33, 94},
                                            {127, 9, 25, 41, 70},
                                            {38, 73, 73, 73, 50},
                                            {1, 1, 127, 1, 1},
                                            {63, 64, 64, 64, 63},
                                            {31, 32, 64, 32, 31},
                                            {127, 32, 24, 32, 127},
                                            {99, 20, 8, 20, 99},
                                            {7, 8, 112, 8, 7},
                                            {97, 81, 73, 69, 67},
                                            {0, 127, 65, 65},
                                            {1, 6, 8, 48, 64},
                                            {0, 65, 65, 127},
                                            {4, 2, 1, 2, 4},
                                            {64, 64, 64, 64, 64},
                                            [64] = {0, 1, 2, 0, 0},
                                            [91] = {8, 54, 65},
                                            [92] = {0, 0, 127},
                                            [93] = {65, 54, 8},
                                            [94] = {8, 4, 8, 16, 8}};
static uint32_t *pixels;
static unsigned row;
static void line(const char *s, size_t n, uint32_t color) {
    // Keep the heading fixed. Scroll in batches to reduce work during boot.
    if (row == 33) {
        memmove(pixels + 36 * FB_WIDTH, pixels + 18 * 14 * FB_WIDTH, 19 * 18 * FB_WIDTH * 4);
        memset(pixels + 21 * 18 * FB_WIDTH, 0, 12 * 18 * FB_WIDTH * 4);
        row = 21;
    }
    uint32_t *p = pixels + (row++ * 18 + 4) * FB_WIDTH + 8;
    for (size_t i = 0; i < n && i < 84; i++) {
        unsigned char c = s[i];
        if (c >= 'a' && c <= 'z')
            c -= 32;
        if (c < 32 || c > 126)
            c = '?';
        for (unsigned x = 0; x < 5; x++)
            for (unsigned y = 0; y < 7; y++)
                if (glyphs[c - 32][x] & (1 << y)) {
                    uint32_t *q = p + 12 * i + 2 * x + 2 * y * FB_WIDTH;
                    q[0] = q[1] = q[FB_WIDTH] = q[FB_WIDTH + 1] = color;
                }
    }
}
void fl_console_init(int first) {
    guest_fb = zx_take_startup_handle(PA_HND(PA_USER0, 3));
    if (!first || !guest_fb)
        return;
    uintptr_t a;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, guest_fb, 0,
                    FB_BYTES, &a))
        return;
    pixels = (void *)a;
    static const char title[] =
        "LIBFLINUX   /   ZIRCON ARM64    |    HARMONYOS PID 1   /   LIVE SERIAL CONSOLE";
    line(title, sizeof title - 1, 0x4fdfcf);
    row = 2;
}
static zx_handle_t takeover;
void fb_listen(void) {
    if (pixels)
        takeover = hub_endpoint("display.takeover", 1);
}
void fb_claim(void) {
    static int claimed;
    if (!claimed) {
        zx_handle_t sock = hub_endpoint("display.takeover", 0);
        if (sock) {
            claimed = !zx_socket_write(sock, 0, "1", 1, NULL);
            zx_handle_close(sock);
        }
    }
}
void fb_direct_claim(void) {
    uint64_t size;
    uint32_t direct = 1;
    if (!zx_vmo_get_size(guest_fb, &size) && size == FL_SCANOUT_BYTES)
        zx_vmo_write(guest_fb, &direct, FB_BYTES + FB_DIRECT, sizeof direct);
    fb_claim();
}
void console_write(const char *s, size_t n) {
    if (!pixels)
        return;
    if (takeover && !zx_object_wait_one(takeover, ZX_SOCKET_READABLE, 0, NULL)) {
        pixels = NULL;
        return;
    }
    uint32_t color = strstr(s, "[ERROR]") ? 0xff976a : 0xc9d5e4;
    while (n) {
        size_t m = 0;
        while (m < n && m < 84 && s[m] != '\n')
            m++;
        if (m)
            line(s, m, color);
        if (m < n && s[m] == '\n')
            m++;
        s += m;
        n -= m;
    }
}
