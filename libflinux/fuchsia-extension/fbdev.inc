#include "panel.h"
#include "fbdev.h"
#include "dkmd.h"
#include "hiace.inc"
#include "linear-scanout.h"
#include "dkmd-cursor.inc"
// Keep the diagnostic associated with the syscall that issued the request.
static _Thread_local unsigned panel_request_hint;

unsigned guest_take_panel_request(void) {
    unsigned hint = panel_request_hint;
    panel_request_hint = 0;
    return hint;
}

static void panel_request_note(unsigned source, unsigned mode, int rc) {
    static _Atomic unsigned counts[4];
    unsigned n = atomic_fetch_add_explicit(&counts[source - 1], 1, memory_order_relaxed) + 1;
    if (!n || (n > 16 && (n & (n - 1))))
        return;
    panel_request_hint = source;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[152];
    int len = snprintf(line, sizeof line,
                       "FL_PANEL_REQUEST pid=%u tid=%u ms=%lld source=%u mode=%u rc=%d n=%u\n",
                       pid, (unsigned)fl_signal_reader(),
                       (long long)(zx_clock_get_monotonic() / 1000000), source, mode, rc, n);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
}

static const struct file fb_node = {"/dev/graphics/fb0", NULL, FB_BYTES, 0020660};

int fb_descriptor(long fd) {
    if (by_fd(fd) != &fb_node)
        return 0;
    return (handles[fd].flags & 3) == 2 ? 1 : -13;
}
static int fb_present_linear(uintptr_t arg, int virtual_fb) {
    struct fl_dpu_frame frame;
    struct fl_vfb_frame vfb;
    if (virtual_fb) {
        if (__arch_copy_from_user(&vfb, (void *)arg, sizeof vfb))
            return -14;
        int rc = fl_vfb_expand(&vfb, &frame);
        if (rc)
            return rc;
    } else if (__arch_copy_from_user(&frame, (void *)arg, sizeof frame))
        return -14;
    struct fl_overlay overlay = {0};
    struct fl_dma *other = NULL;
    size_t extent = 0;
#ifdef FL_CORE_IMAGES
    if (!virtual_fb && frame.count == 2) {
        // DPU orders planes bottom to top. Identify the device plane by
        // its live BufferHandle, not by size or presentation order.
        struct fl_dma *a = dma_by_fd(frame.layers[0].fd), *b = dma_by_fd(frame.layers[1].fd);
        if (!a || !b || a->koid == b->koid) return -9;
        struct fl_plane pa, pb;
        int ha = fl_plane_lookup(a->koid,&pa), hb = fl_plane_lookup(b->koid,&pb);
        static unsigned seen_pairs;
        if (++seen_pairs<=8 || !(seen_pairs & (seen_pairs-1))) {
            char line[152];
            int n=snprintf(line,sizeof line,"FL_DUAL_INPUT n=%u match=%d/%d stride=%u/%u size=%zu/%zu fmt=%u/%u\n",
                           seen_pairs,ha,hb,frame.layers[0].stride,frame.layers[1].stride,
                           a->size,b->size,frame.layers[0].format,frame.layers[1].format);
            zx_debug_write(line,n);
        }
        if (!ha && !hb) return -95;
        unsigned index = hb && (!ha || (pa.width == FB_WIDTH && pa.height == FB_HEIGHT));
        other = index ? b : a;
        overlay.plane = index ? pb : pa;
        overlay.top = index;
        const struct fl_dpu_layer *l = &frame.layers[index];
        if (l->secure || (other->flags & 3)==1) return -13;
        if (l->stride != overlay.plane.stride || !fl_plane_valid(&overlay.plane,other->size)) return -22;
        if (l->format!=5 && l->format!=6 && l->format!=12 && l->format!=13) return -95;
        overlay.swap = l->format==5 || l->format==6;
        overlay.opaque = l->format==5 || l->format==12;
        if (l->acquire>=0) {
            int ready=fl_fence_acquire_ready(l->acquire);
            if (ready<=0) return ready ? ready : -EAGAIN;
        }
        extent=(size_t)(overlay.plane.height-1)*l->stride+4*overlay.plane.width;
        frame.layers[0]=frame.layers[1-index];
        frame.count=1;
    }
#endif
    if (frame.count != 1) {
        static unsigned rejected;
        if (++rejected <= 8) {
            char line[164];
            int n = snprintf(line,sizeof line,
                "FL_FB unsupported layers=%u tunnel=%u/%u stride=%u/%u fmt=%u/%u\n",
                frame.count,frame.tunnel_count,frame.tunnel_layer,frame.layers[0].stride,
                frame.layers[1].stride,frame.layers[0].format,frame.layers[1].format);
            zx_debug_write(line,n);
        }
        return -95;
    }
    const struct fl_dpu_layer *layer = frame.layers;
    struct fl_dma *buffer = dma_by_fd(layer->fd);
    if (!buffer)
        return -9;
    if ((buffer->flags & 3) == 1)
        return -13;
    // The independent cursor is never part of the primary layer buffer.
    if (!virtual_fb && frame.tunnel_layer == 1 && frame.tunnel_count <= 1 &&
        fl_dpu_has_cursor(guest_fb))
        frame.tunnel_count = frame.tunnel_layer = 0;
    int swap = virtual_fb ? fl_dpu_linear(&frame, buffer->size) :
                            fl_dpu_linear_online(&frame, buffer->size);
    if (swap < 0)
        return swap;
    if (!virtual_fb && layer->acquire >= 0) {
        int ready = fl_fence_acquire_ready(layer->acquire);
        if (ready < 0)
            return ready;
        if (!ready)
            return -EAGAIN;
    }
    int fence = -1;
    if (!virtual_fb && frame.fence_pt) {
        fence = fl_fence_present_begin(frame.fence_pt);
        if (fence < 0)
            return fence;
    }
    int copy_rc;
    if (other) {
        uintptr_t ptr;
        zx_handle_t root=zx_vmar_root_self();
        copy_rc=-12;
        if (!zx_vmar_map(root,ZX_VM_PERM_READ,0,other->vmo,0,extent,&ptr)) {
            overlay.data=(const uint8_t *)ptr;
            copy_rc=fb_copy_planes(buffer->vmo,layer->stride,swap,frame.index,&overlay);
            zx_vmar_unmap(root,ptr,extent);
        }
        static unsigned pairs;
        if (++pairs<=12 || !(pairs & (pairs-1))) {
            char line[112];
            int len=snprintf(line,sizeof line,"FL_DUAL n=%u layer=%u top=%d rc=%d frame=%u\n",
                             pairs,overlay.plane.id,overlay.top,copy_rc,frame.index);
            zx_debug_write(line,len);
        }
    } else {
        copy_rc=fb_copy_linear(buffer->vmo, layer->stride, swap, frame.index);
    }
    // The online DKMD command is write-only. The release fence returned
    // by CREATE_FENCE completes here because scanout owns a private copy.
#ifdef FL_CORE_IMAGES
    if (!copy_rc && !virtual_fb && frame.cmdlist) {
        int released = cmdlist_present_release(frame.scene, frame.cmdlist);
        static unsigned completed;
        unsigned n = ++completed;
        if (!(n & (n - 1))) {
            char line[128];
            snprintf(line, sizeof line, "FL_FB complete n=%u scene=%u id=%llx released=%d\n",
                     n, (unsigned)frame.scene, (unsigned long long)frame.cmdlist, released);
            zx_debug_write(line, strlen(line));
        }
    }
#endif
    if (fence >= 0)
        fl_fence_present_end(fence, !copy_rc);
    if (copy_rc)
        return copy_rc;
    if (virtual_fb) {
        // The caller may immediately reuse its source after this copy.
        vfb.out_fence = -1;
        if (copyout(arg, &vfb, sizeof vfb) < 0)
            return -14;
    }
    return 0;
}

static long fb_ioctl(unsigned long cmd, uintptr_t arg) {
    if (fl_board_fb_ioctl)
        return fl_board_fb_ioctl(guest_fb, cmd, arg);
    // Linux sys_ioctl receives an unsigned int, including when a guest
    // sign-extends an _IOR command to pass it in its syscall register.
    cmd = (uint32_t)cmd;
    if (cmd == FL_TUNNEL_PRESENT || cmd == FL_CURSOR_STATS ||
        cmd == FL_TUNNEL_BIND || cmd == FL_TUNNEL_UNBIND)
        return fl_cursor_ioctl((unsigned)cmd, arg);
    if (cmd == FL_DISP_SET_HIACE_HIST_CONFIG || cmd == FL_DISP_GET_HIACE_HIST ||
        cmd == FL_DISP_SET_HIACE_LUT || cmd == FL_DISP_WAKE_HIACE_HIST)
        return hiace_ioctl((unsigned)cmd, arg);
    if (cmd == FL_DISP_GET_DP_HDMI_LINK_INFO) {
        struct fl_dpu_link link;
        uint32_t n;
        uint8_t edid[FB_EDID_MAX];
        if (__arch_copy_from_user(&link, (void *)arg, sizeof link))
            return -14;
        if (fb_power_word(guest_fb, FB_EDID_LENGTH, &n) || !n)
            return -61;
        if (n > FB_EDID_MAX || link.length > FB_EDID_MAX || n > link.length)
            return -22;
        if (zx_vmo_read(guest_fb, edid, FB_BYTES + FB_EDID_DATA, n) ||
            fb_edid_length(edid, n) != n)
            return -5;
        link.length = n;
        if (copyout(link.edid, edid, n) < 0 || copyout(arg, &link, sizeof link) < 0)
            return -14;
        return 0;
    }
    if (cmd == FL_DISP_SET_HDR_CONFIG) {
        struct fl_dpu_hdr hdr;
        if (__arch_copy_from_user(&hdr, (void *)arg, sizeof hdr))
            return -14;
        int rc = fl_dpu_hdr_policy(&hdr);
        static unsigned reports;
        if (reports++ < 4) {
            char line[64];
            snprintf(line, sizeof line, "FL_FB HDR policy SDR scanout rc=%d\n", rc);
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    if (cmd == FL_DISP_GET_PRODUCT_CONFIG) {
        struct fl_dpu_product p;
        int rc = fl_dpu_product_get(guest_fb, &p);
        if (!rc && copyout(arg, &p, sizeof p) < 0)
            rc = -14;
        static unsigned reports;
        if (reports++ < 4) {
            char line[96];
            snprintf(line, sizeof line, "FL_FB product %ux%u rc=%d framework=%u hz=%u\n", FB_WIDTH, FB_HEIGHT, rc,
                     rc ? 0u : (unsigned)(p.drv_feature & 7), rc ? 0u : p.fps[0]);
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    if (cmd == FL_DISP_GET_ALSC_INFO) {
        // Neither linear scanout backend has under-panel light sensor
        // compensation or calibration blocks. A normal brightness change
        // does not constitute a pending ALSC backlight matrix update.
        const struct fl_dpu_alsc info = {0};
        uint64_t bytes;
        int rc = zx_vmo_get_size(guest_fb, &bytes) || bytes < FB_BYTES ? -19 :
                 copyout(arg, &info, sizeof info) < 0 ? -14 : 0;
        static unsigned reports;
        if (reports++ < 2) {
            char line[96];
            snprintf(line, sizeof line, "FL_FB ALSC enabled=%u rc=%d ms=%ld\n",
                     info.enabled, rc, (long)(zx_clock_get_monotonic() / 1000000));
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    // These sample the HDR processing hardware. There are no measurements
    // in SDR mode. Do not return a fictional all-black HDR histogram.
    if (cmd == FL_DISP_GET_HDR_MEAN || cmd == FL_DISP_GET_HDR_STATISTIC)
        return -95;
    if (cmd == FL_DISP_GET_PRODUCT_EXT_CONFIG) {
        struct fl_dpu_ext p = {.width = FB_WIDTH, .height = FB_HEIGHT};
        uint64_t size;
        if (zx_vmo_get_size(guest_fb, &size) || size < FB_BYTES)
            return -19;
        fb_mode_timing(fb_refresh_hz(guest_fb), p.porch);
        return copyout(arg, &p, sizeof p) < 0 ? -14 : 0;
    }
    if (cmd == FL_DISP_SAFE_FRM_RATE) {
        uint32_t hz;
        if (__arch_copy_from_user(&hz, (void *)arg, sizeof hz))
            return -14;
        return fb_set_floor(guest_fb, hz);
    }
    if (cmd == FL_DISP_DEVICE_IOBLANK || cmd == 0x4611) {
        int rc = fb_request_blank(guest_fb, (unsigned)arg);
        panel_request_note(cmd == FL_DISP_DEVICE_IOBLANK ? 1 : 2, (unsigned)arg, rc);
        if (!rc && (unsigned)arg)
            hiace_stop(1);
        return rc;
    }
    if (cmd == FL_DISP_GET_PANEL_POWER_STATUS) {
        uint32_t off;
        if (fb_power_word(guest_fb, 8, &off))
            return -95;
        return copyout(arg, &off, sizeof off) < 0 ? -14 : 0;
    }
    if (cmd == FL_DISP_CREATE_FENCE) {
        struct fl_disp_present_fence pf;
        if (__arch_copy_from_user(&pf, (void *)arg, sizeof pf))
            return -14;
        if (pf.present_client_index && (pf.present_client_index > 3 || !fl_dpu_has_cursor(guest_fb)))
            return -95;
        if (!guest_fb)
            return -19;
        int fd = fl_fence_present_create(&pf.fence_pt);
        if (fd < 0)
            return fd;
        pf.fence_fd = fd;
        pf.pad = 0;
        pf.present_client_index = 0;
        pf.tail_pad = 0;
        if (copyout(arg, &pf, sizeof pf) < 0) {
            close_fd(fd);
            return -14;
        }
        return 0;
    }
    if (cmd == FL_DISP_RELEASE_FENCE) {
        int32_t fd;
        if (__arch_copy_from_user(&fd, (void *)arg, sizeof fd))
            return -14;
        // The HAL can cancel an unsubmitted frame and owns closing the fd.
        return fd < 0 ? 0 : fl_fence_present_cancel(fd);
    }
    if (cmd == FL_DISP_PRESENT || cmd == FL_VFB_PRESENT) {
        int rc = fb_present_linear(arg, cmd == FL_VFB_PRESENT);
        static unsigned reports, errors;
        if (rc ? errors++ < 8 : reports++ < 2) {
            char line[64];
            snprintf(line, sizeof line, "FL_FB present rc=%d virtual=%d\n", rc, cmd == FL_VFB_PRESENT);
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    if (cmd == PANEL_GET || cmd == PANEL_SET) {
        struct display_engine_param req;
        if (__arch_copy_from_user(&req, (void *)arg, sizeof req))
            return -14;
        int rc = panel_ioctl(cmd, &req);
        if (!rc && cmd == PANEL_GET && copyout(arg, &req, sizeof req) < 0)
            rc = -14;
        static unsigned reports;
        if (reports++ < 16) {
            char line[100];
            snprintf(line, sizeof line, "FL_PANEL cmd=%lx id=%u modules=%x rc=%d\n", cmd,
                     req.panel_id, req.modules, rc);
            zx_debug_write(line, strlen(line));
            if (cmd == PANEL_SET && (req.modules & DISPLAY_ENGINE_SAFE_FRAME_RATE)) {
                snprintf(line, sizeof line, "FL_PANEL_RATE full=%u partial=%u refresh=%u rc=%d\n",
                         req.safe_frame_rate, req.safe_partial_frame_rate, fb_refresh_hz(guest_fb), rc);
                zx_debug_write(line, strlen(line));
            }
        }
        return rc;
    }
    if (cmd == 0x4600) {
        struct fl_fb_var v = fb_var;
        uint32_t porch[6];
        uint32_t clock = fb_mode_timing(fb_refresh_hz(guest_fb), porch);
        v.timing[0] = (uint32_t)((1000000000000ULL + clock / 2) / clock);
        return copyout(arg, &v, sizeof v) < 0 ? -14 : 0;
    }
    if (cmd == 0x4602)
        return copyout(arg, &fb_fix, sizeof fb_fix) < 0 ? -14 : 0;
    static unsigned logs;
    if (logs++ < 16) {
        char line[80];
        snprintf(line, sizeof line, "FL_FB unsupported ioctl=%lx\n", cmd);
        zx_debug_write(line, strlen(line));
    }
    return -25;
}
static long fb_io(long nr, long fd, uint64_t *x) {
    int writing = nr == FL_write || nr == FL_pwrite64;
    unsigned mode = handles[fd].flags & 3;
    if (mode == (writing ? 0 : 1))
        return -9;
    int advance = nr == FL_read || nr == FL_write;
    size_t pos = advance ? handles[fd].pos : x[3];
    if (!x[2] || pos >= FB_BYTES)
        return writing && x[2] ? -28 : 0;
    size_t count = x[2] < FB_BYTES - pos ? x[2] : FB_BYTES - pos;
    if (writing)
        fb_direct_claim();
    unsigned char buf[4096];
    for (size_t at = 0; at < count;) {
        size_t k = count - at < sizeof buf ? count - at : sizeof buf;
        if (writing) {
            if (__arch_copy_from_user(buf, (void *)(x[1] + at), k))
                return at ? (long)at : -14;
            if (zx_vmo_write(guest_fb, buf, pos + at, k))
                return at ? (long)at : -5;
        } else {
            if (zx_vmo_read(guest_fb, buf, pos + at, k))
                return at ? (long)at : -5;
            if (copyout(x[1] + at, buf, k) < 0)
                return at ? (long)at : -14;
        }
        at += k;
        if (advance)
            handles[fd].pos = pos + at;
    }
    return count;
}
