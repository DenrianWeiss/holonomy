// QEMU virt fw_cfg MMIO. Keep DMA descriptors in a separate VMO from scanout.
#include "ramfb.h"
#include <string.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#define BE16 __builtin_bswap16
#define BE32 __builtin_bswap32
#define BE64 __builtin_bswap64
#define TRY(f)                                                                                     \
    do {                                                                                           \
        int status = (f);                                                                          \
        if (status)                                                                                \
            return status;                                                                         \
    } while (0)
zx_handle_t guest_fb;
struct packet {
    uint32_t control, length;
    uint64_t payload;
    uint64_t pixels;
    uint32_t fourcc, flags, width, height, stride;
};
static uint32_t get(volatile uint8_t *reg, int bytes) {
    uint32_t n = 0;
    while (bytes--)
        n = n * 256 + *reg;
    return n;
}
static int alloc(zx_handle_t bti, size_t n, zx_handle_t *h, zx_paddr_t *phys) {
    zx_handle_t pin;
    TRY(zx_vmo_create_contiguous(bti, n, 0, h));
    return zx_bti_pin(bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS, *h, 0, n, phys,
                      1, &pin);
}
int display_start(zx_handle_t mmio, zx_handle_t bti) {
    uintptr_t addr;
    zx_handle_t config;
    TRY(zx_vmo_create_physical(mmio, 0x9020000, 4096, &config));
    TRY(zx_vmo_set_cache_policy(config, ZX_CACHE_POLICY_UNCACHED_DEVICE));
    TRY(zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, config, 0, 4096,
                    &addr));
    volatile uint8_t *reg = (void *)addr;
    *(volatile uint16_t *)(reg + 8) = BE16(0x19);
    unsigned count = get(reg, 4), sel = 0;
    if (count > 1024)
        return -1;
    for (unsigned i = 0; i < count; i++) {
        unsigned bytes = get(reg, 4), key = get(reg, 2);
        get(reg, 2);
        char name[56];
        for (unsigned j = 0; j < sizeof name; j++)
            name[j] = *reg;
        if (bytes == 28 && !memcmp(name, "etc/ramfb", 10))
            sel = key;
    }
    if (!sel)
        return 0;
    zx_paddr_t pixels, phys;
    zx_handle_t ctl, fb;
    TRY(alloc(bti, FB_BYTES, &fb, &pixels));
    TRY(alloc(bti, 4096, &ctl, &phys));
    TRY(zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, ctl, 0, 4096,
                    &addr));
    volatile struct packet *p = (void *)addr;
    *p = (struct packet){BE32((sel << 16) | 24), BE32(28),         BE64(phys + 16),
                         BE64(pixels),           BE32(0x34325258), 0,
                         BE32(FB_WIDTH),         BE32(FB_HEIGHT),  BE32(FB_WIDTH * 4)};
    __asm__ volatile("dmb sy" ::: "memory");
    *(volatile uint64_t *)(reg + 16) = BE64(phys);
    zx_time_t end = zx_deadline_after(1000000000);
    while (p->control)
        if (zx_clock_get_monotonic() > end)
            return -1;
    TRY(zx_handle_duplicate(fb,
                            ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP | ZX_RIGHT_DUPLICATE |
                                ZX_RIGHT_TRANSFER | ZX_RIGHT_GET_PROPERTY,
                            &guest_fb));
    static const char msg[] = "FL_DISPLAY scanout " FB_TAG " XRGB8888\n";
    zx_debug_write(msg, sizeof msg - 1);
    return 0;
}
