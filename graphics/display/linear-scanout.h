// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// The caller validates format, protection, dimensions, size and fences.
static int fb_copy_linear(zx_handle_t vmo, unsigned stride, int swap, uint32_t frame_index) {
    size_t n = (size_t)(FB_HEIGHT - 1) * stride + FB_WIDTH * 4;
    uintptr_t src, dst;
    zx_handle_t root = zx_vmar_root_self();
    if (zx_vmar_map(root, ZX_VM_PERM_READ, 0, vmo, 0, n, &src))
        return -12;
    uint64_t length = 0;
    size_t mapped = !zx_vmo_get_size(guest_fb, &length) && length == FL_SCANOUT_BYTES ?
                        FL_SCANOUT_BYTES : FB_BYTES;
    if (zx_vmar_map(root, ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, guest_fb, 0, mapped, &dst)) {
        zx_vmar_unmap(root, src, n);
        return -12;
    }
    fb_claim();
    for (unsigned y = 0; y < FB_HEIGHT; ++y) {
        const uint32_t *in = (const uint32_t *)(src + (size_t)y * stride);
        uint32_t *out = (uint32_t *)dst + y * FB_WIDTH;
        if (!swap && !hiace.gamma_enabled)
            memcpy(out, in, FB_WIDTH * 4);
        else
            for (unsigned x = 0; x < FB_WIDTH; ++x) {
                uint32_t c = in[x];
                if (swap)
                    c = (c & 0xff00ff00u) | ((c & 255u) << 16) | ((c >> 16) & 255u);
                out[x] = hiace.gamma_enabled ? hiace_gamma_pixel(c) : c;
            }
    }
    if (mapped == FL_SCANOUT_BYTES)
        __atomic_fetch_add((uint32_t *)(dst + FB_BYTES + FB_FRAME_COUNT), 1, __ATOMIC_RELEASE);
    hiace_sample((const uint32_t *)dst, frame_index);
    zx_vmar_unmap(root, dst, mapped);
    zx_vmar_unmap(root, src, n);
    return 0;
}
#ifdef FL_CORE_IMAGES
int fl_scanout_cpu(zx_handle_t vmo, unsigned swap) {
    if (fl_board_fb_ioctl || !guest_fb)
        return -95;
    return fb_copy_linear(vmo, FB_WIDTH * 4, swap, 0);
}
#endif
