// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "dual-plane.h"
#if FL_HOST_DISPLAY
#include "host-frame.h"
#endif
// The caller validates format, protection, dimensions, size and fences.
static int fb_copy_planes(zx_handle_t vmo, unsigned stride, int swap, uint32_t frame_index, const struct fl_overlay *overlay) {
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
    int unchanged = 0;
#if FL_HOST_DISPLAY
    zx_time_t copy_begin = zx_clock_get_monotonic();
    struct fl_host_frame selected = {0};
    struct fl_host_damage damage = {0};
    if (mapped == FL_SCANOUT_BYTES) {
        zx_info_handle_basic_t info;
        if (!overlay && !hiace.gamma_enabled && stride == FB_WIDTH*4 && swap &&
            !zx_object_get_info(vmo,ZX_INFO_HANDLE_BASIC,&info,sizeof info,NULL,NULL)) {
            struct fl_host_frame entry;
            if (!zx_vmo_read(guest_fb,&entry,fl_host_offset(info.koid),sizeof entry) &&
                entry.koid == info.koid && entry.token) selected = entry;
        }
        selected.frame = __atomic_load_n((uint32_t *)(dst+FB_BYTES+FB_FRAME_COUNT),__ATOMIC_RELAXED)+1;
        struct fl_host_frame prior;
        memcpy(&prior,(void *)(dst+FB_BYTES+FL_HOST_CURRENT),sizeof prior);
        if (selected.token && prior.token && prior.koid && selected.frame == prior.frame+1u &&
            selected.token != prior.token) {
            damage.previous = prior.token;
            for (unsigned y = 0; y < FB_HEIGHT; ++y)
                fl_host_repair_row(&damage,y,(const uint32_t *)src+y*FB_WIDTH,
                                   (uint32_t *)dst+y*FB_WIDTH,FB_WIDTH);
        } else {
            unchanged = fl_host_same(selected,prior,(const uint32_t *)src,(const uint32_t *)dst,FB_BYTES/4);
        }
        if (selected.token && prior.token == selected.token && !unchanged) {
            // CPU mutation invalidates this generation only. Never erase
            // a concurrent producer's newer publication in the same slot.
            struct fl_host_frame *slot = (void *)(dst+fl_host_offset(selected.koid));
            uint32_t token = selected.token;
            __atomic_compare_exchange_n(&slot->token,&token,0,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
            selected.token = 0;
        }
    }
#endif
    int copied = unchanged;
#if FL_HOST_DISPLAY
    copied |= damage.previous != 0;
#endif
    for (unsigned y = 0; !copied && y < FB_HEIGHT; ++y) {
        const uint32_t *in = (const uint32_t *)(src + (size_t)y * stride);
        uint32_t *out = (uint32_t *)dst + y * FB_WIDTH;
        int mix = overlay && (int64_t)y >= overlay->plane.dest.y &&
                  (int64_t)y - overlay->plane.dest.y < overlay->plane.dest.h;
        if (!mix && !swap && !hiace.gamma_enabled)
            memcpy(out, in, FB_WIDTH * 4);
        else
            for (unsigned x = 0; x < FB_WIDTH; ++x) {
                uint32_t c = in[x];
                if (swap)
                    c = (c & 0xff00ff00u) | ((c & 255u) << 16) | ((c >> 16) & 255u);
                if (mix)
                    c = fl_mix_pixel(overlay,x,y,c);
                out[x] = hiace.gamma_enabled ? hiace_gamma_pixel(c) : c;
            }
    }
#if FL_HOST_DISPLAY
    if (mapped == FL_SCANOUT_BYTES) {
        struct fl_host_selection current = {selected, unchanged, damage};
        memcpy((void *)(dst+FB_BYTES+FL_HOST_CURRENT),&current,sizeof current);
    }
#endif
    if (mapped == FL_SCANOUT_BYTES) {
        __atomic_fetch_add((uint32_t *)(dst + FB_BYTES + FB_FRAME_COUNT), 1, __ATOMIC_RELEASE);
#if FL_HOST_DISPLAY
        zx_time_t ready = zx_clock_get_monotonic();
        if (selected.token || overlay)
            zx_object_signal(guest_fb, 0, FB_READY_SIGNAL);
        if (selected.frame <= 8192 && (!unchanged || selected.frame <= 32)) {
            char line[160];
            int k = snprintf(line,sizeof line,"FL_IO_SELECT frame=%u swap=%d gamma=%u token=%u begin=%ld ready=%ld\n",
                             selected.frame,swap,!!hiace.gamma_enabled,selected.token,
                             (long)(copy_begin/1000),(long)(ready/1000));
            zx_debug_write(line,k);
        }
#endif
    }
    hiace_sample((const uint32_t *)dst, frame_index);
    zx_vmar_unmap(root, dst, mapped);
    zx_vmar_unmap(root, src, n);
    return 0;
}
static int fb_copy_linear(zx_handle_t vmo, unsigned stride, int swap, uint32_t frame_index) {
    return fb_copy_planes(vmo,stride,swap,frame_index,NULL);
}
#ifdef FL_CORE_IMAGES
int fl_scanout_cpu(zx_handle_t vmo, unsigned swap) {
    if (fl_board_fb_ioctl || !guest_fb)
        return -95;
    return fb_copy_linear(vmo, FB_WIDTH * 4, swap, 0);
}
#endif
