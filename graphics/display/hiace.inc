// SPDX-License-Identifier: GPL-2.0-only
#include "hiace.h"

// The software composer publishes and consumes snapshots under the guest gate.
// Only completed writes from the linear present path publish statistics.
static struct {
    struct fl_hiace_config config;
    struct fl_hiace_hist hist;
    unsigned ready, wake, collecting;
    int gamma_enabled;
    uint8_t gamma[256];
} hiace = {.config = {HIACE_ENABLE, HIACE_CAP_LOCAL | HIACE_CAP_GLOBAL, 16}};
struct hiace_waiter {
    struct hiace_waiter *next;
    zx_handle_t event;
};
static struct hiace_waiter *hiace_waiters;

static void hiace_notify(void) {
    for (struct hiace_waiter *waiter = hiace_waiters; waiter; waiter = waiter->next)
        zx_object_signal(waiter->event, 0, ZX_USER_SIGNAL_0);
}

static void hiace_stop(int discard) {
    if (discard)
        hiace.ready = 0;
    ++hiace.wake;
    hiace_notify();
}

static unsigned hiace_luma(unsigned r, unsigned g, unsigned b) {
    return (54 * r + 183 * g + 19 * b + 128) >> 8;
}

static unsigned hiace_apply_delta(unsigned value, int delta) {
    int adjusted = (int)value + delta;
    return adjusted < 0 ? 0 : adjusted > 255 ? 255 : (unsigned)adjusted;
}

static uint32_t hiace_gamma_pixel(uint32_t bgra) {
    unsigned r = bgra >> 16 & 255, g = bgra >> 8 & 255, b = bgra & 255;
    unsigned y = hiace_luma(r, g, b);
    int delta = (int)hiace.gamma[y] - (int)y;
    return (bgra & 0xff000000u) | (hiace_apply_delta(r, delta) << 16) |
           (hiace_apply_delta(g, delta) << 8) | hiace_apply_delta(b, delta);
}

static int hiace_blank(void) {
    uint32_t blank;
    return !fb_power_word(guest_fb, 4, &blank) && blank;
}

static void hiace_sample(const uint32_t *pixels, uint32_t index) {
    if (!hiace.collecting || hiace.config.status == HIACE_DISABLE ||
        (hiace.config.status == HIACE_SINGLE && hiace.ready) || hiace_blank())
        return;
    enum { BLOCK_WIDTH = FB_WIDTH / HIACE_BLOCKS, BLOCK_HEIGHT = (FB_HEIGHT + HIACE_BLOCKS - 1) / HIACE_BLOCKS };
    struct fl_hiace_hist hist = {
        .local_width = hiace.config.local_width, .half_width = BLOCK_WIDTH / 2,
        .half_height = BLOCK_HEIGHT / 2, .folding_mode = HIACE_DEFAULT_FOLD,
        .frame_index = index, .right = FB_WIDTH, .bottom = FB_HEIGHT,
    };
    int local = hiace.config.caps & HIACE_CAP_LOCAL;
    int global = hiace.config.caps & HIACE_CAP_GLOBAL;
    for (unsigned row = 0; row < FB_HEIGHT; ++row) {
        for (unsigned col = 0; col < FB_WIDTH; ++col) {
            uint32_t pixel = *pixels++;
            unsigned r = pixel >> 16 & 255, g = pixel >> 8 & 255, b = pixel & 255;
            unsigned y = hiace_luma(r, g, b);
            if (global) {
                unsigned low = r < g ? r : g, high = r > g ? r : g;
                unsigned sat = (high > b ? high : b) - (low < b ? low : b);
                ++hist.global[y >> 3];
                ++hist.saturation[sat >> 3];
                hist.sum_saturation += sat;
            }
            if (local) {
                unsigned x = col / BLOCK_WIDTH;
                if (x >= HIACE_BLOCKS)
                    x = HIACE_BLOCKS - 1;
                unsigned block = row / BLOCK_HEIGHT * HIACE_BLOCKS + x;
                ++hist.local[block][y >> 4];
            }
        }
    }
    if (global)
        hist.valid |= HIACE_VALID_GLOBAL;
    if (local) {
        hist.valid |= HIACE_VALID_LOCAL;
        if (hist.local_width == 8) {
            unsigned largest = (FB_WIDTH - (HIACE_BLOCKS - 1) * BLOCK_WIDTH) * BLOCK_HEIGHT;
            while ((largest >> hist.local_shift) > 255)
                ++hist.local_shift;
            for (unsigned block = 0; block < HIACE_BLOCKS * HIACE_BLOCKS; ++block)
                for (unsigned bin = 0; bin < HIACE_LOCAL_BINS; ++bin)
                    hist.local[block][bin] >>= hist.local_shift;
        }
    }
    hiace.hist = hist;
    hiace.ready = 1;
    hiace_notify();
}

static int hiace_copy_hist(uintptr_t arg) {
    if (copyout(arg, &hiace.hist, sizeof hiace.hist) < 0)
        return -EFAULT;
    hiace.ready = 0;
    if (hiace.config.status == HIACE_SINGLE) {
        hiace.config.status = HIACE_DISABLE;
        hiace_stop(0);
    }
    return 0;
}

static long hiace_get_hist(uintptr_t arg) {
    if (!arg)
        return -EFAULT;
    hiace.collecting = 1;
    if (hiace.config.status == HIACE_DISABLE || hiace_blank())
        return -EAGAIN;
    if (hiace.ready)
        return hiace_copy_hist(arg);
    struct hiace_waiter waiter = {.next = hiace_waiters};
    if (zx_event_create(0, &waiter.event))
        return -ENOMEM;
    zx_handle_t interrupt;
    long rc = fl_poll_begin(0, 0, 0, &interrupt);
    if (rc) {
        zx_handle_close(waiter.event);
        return rc;
    }
    hiace_waiters = &waiter;
    unsigned wake = hiace.wake;
    zx_time_t deadline = zx_deadline_after(100000000000ll);
    for (;;) {
        zx_wait_item_t waits[] = {{waiter.event, ZX_USER_SIGNAL_0, 0}, {interrupt, ZX_USER_SIGNAL_0, 0}};
        guest_wait_unlock();
        int status = zx_object_wait_many(waits, 2, deadline);
        guest_wait_lock();
        if (hiace.ready) {
            rc = hiace_copy_hist(arg);
            break;
        }
        if (wake != hiace.wake || hiace_blank()) {
            rc = -EAGAIN;
            break;
        }
        if (fl_poll_interrupted()) {
            rc = -EINTR;
            break;
        }
        if (status) {
            rc = status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
            break;
        }
        zx_object_signal(waiter.event, ZX_USER_SIGNAL_0, 0);
    }
    struct hiace_waiter **slot = &hiace_waiters;
    while (*slot != &waiter)
        slot = &(*slot)->next;
    *slot = waiter.next;
    zx_handle_close(waiter.event);
    return fl_poll_end(rc);
}

static long hiace_ioctl(unsigned cmd, uintptr_t arg) {
    uint64_t bytes;
    if (!guest_fb || zx_vmo_get_size(guest_fb, &bytes) || bytes < FB_BYTES)
        return -ENODEV;
    if (cmd == FL_DISP_GET_HIACE_HIST)
        return hiace_get_hist(arg);
    if (cmd == FL_DISP_WAKE_HIACE_HIST) {
        // VOL_AL00 wakes the internal wait queue without reading the argument.
        hiace_stop(0);
        return 0;
    }
    if (cmd == FL_DISP_SET_HIACE_HIST_CONFIG) {
        struct fl_hiace_config config;
        if (__arch_copy_from_user(&config, (const void *)arg, sizeof config))
            return -EFAULT;
        if (config.status > HIACE_SINGLE || config.caps & ~(HIACE_CAP_LOCAL | HIACE_CAP_GLOBAL | HIACE_CAP_FNA))
            return -EINVAL;
        if (config.status != HIACE_DISABLE) {
            if (!config.caps || ((config.caps & HIACE_CAP_LOCAL) && config.local_width != 8 && config.local_width != 16))
                return -EINVAL;
            if (config.caps & HIACE_CAP_FNA)
                return -EOPNOTSUPP;
        }
        hiace.config = config;
        hiace.collecting = config.status != HIACE_DISABLE;
        hiace_stop(1);
        return 0;
    }
    struct fl_hiace_lut lut;
    if (__arch_copy_from_user(&lut, (const void *)arg, sizeof lut))
        return -EFAULT;
    static unsigned lut_reports;
    if (lut_reports++ < 4) {
        char msg[89];
        snprintf(msg, sizeof msg, "FL_FB_HIACE_LUT update=%x enable=%x\n", lut.update, lut.enable);
        zx_debug_write(msg, strlen(msg));
    }
    if (lut.update & ~HIACE_LUT_MASK)
        return -EINVAL;
    // VOL_AL00 applies only tables requested by update_info. Reject an
    // unsupported update before changing the current SDR transfer curve.
    if (lut.update & ~HIACE_LUT_LUMA_GAMMA)
        return -EOPNOTSUPP;
    if (!lut.update)
        return 0;
    for (unsigned i = 0; i < 63; ++i)
        if (lut.luma_gamma[i] > 1023)
            return -EINVAL;
    hiace.gamma_enabled = 0;
    for (unsigned i = 0; i < 256; ++i) {
        unsigned sample = i * 62, at = sample / 255, fraction = sample % 255;
        unsigned value = lut.luma_gamma[at] * (255 - fraction);
        if (fraction)
            value += lut.luma_gamma[at + 1] * fraction;
        hiace.gamma[i] = (value + 511) / 1023;
        hiace.gamma_enabled |= hiace.gamma[i] != i;
    }
    return 0;
}
