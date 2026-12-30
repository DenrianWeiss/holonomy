// SPDX-License-Identifier: GPL-2.0-only
#include "panel-sysfs.h"
// Huawei dpu_comp_vsync.c waits for a new enabled timestamp. Clearing
// before the second read closes the check-to-wait race. The shared VMO
// signal is only a wake hint; each reader checks its own prior timestamp.
static int panel_wait_vsync(unsigned fd, const struct file *file, zx_time_t *stamp) {
    zx_time_t previous = *stamp;
    zx_handle_t interrupt;
    int rc = fl_poll_begin(0, 0, 0, &interrupt);
    if (rc)
        return rc;
    for (;;) {
        uint32_t enabled;
        if (zx_object_signal(guest_fb, FB_VSYNC_SIGNAL, 0) ||
            fb_vsync_time(guest_fb, stamp) || fb_power_word(guest_fb, FB_VSYNC_ENABLE, &enabled)) {
            rc = -EIO;
            break;
        }
        if (*stamp != previous && enabled)
            break;
        zx_wait_item_t items[] = {
            {interrupt, ZX_USER_SIGNAL_0, 0}, {guest_fb, FB_VSYNC_SIGNAL, 0}
        };
        guest_wait_unlock();
        int status = zx_object_wait_many(items, 2, ZX_TIME_INFINITE);
        guest_wait_lock();
        if (fl_poll_interrupted())
            rc = -EINTR;
        else if (handles[fd].file != file)
            rc = -EBADF;
        else if (status)
            rc = -EIO;
        if (rc)
            break;
    }
    return (int)fl_poll_end(rc);
}
static long panel_attr_io(const struct file *f, unsigned fd, long nr, uint64_t *x) {
#ifdef FL_CORE_IMAGES
    if (extra_dev_is(f))
        return extra_dev_io(f, fd, nr, x);
#endif
    unsigned lead = description(fd), flags = handles[lead].flags;
    int write = nr == FL_write || nr == FL_pwrite64;
    int seq = nr == FL_read || nr == FL_write;
    size_t off = seq ? handles[lead].pos : x[3];
    if ((flags & 0x200000) || (write ? !(flags & 3) : (flags & 3) == 1))
        return -EBADF;
    if (!x[2])
        return 0;
    if ((long)off < 0)
        return -EINVAL;
    char buf[128];
    const char *path = f->path, *key = strrchr(path, '/') + 1;
    int led = !strncmp(path, "/sys/class/leds/", 16);
    int power = !strcmp(key, "blank") || !strcmp(key, "bl_power");
    struct dev_attrs *a = device_attr(f);
    if (!a)
        return -ENODEV;
    long n = 0;
    if (write) {
        if (!(f->mode & 0222))
            return -EACCES;
        if (x[2] >= sizeof buf)
            return -E2BIG;
        if (__arch_copy_from_user(buf, (void *)x[1], x[2]))
            return -EFAULT;
        buf[x[2]] = 0;
    }
    if (fl_board_panel_attr) {
        n = fl_board_panel_attr(path, write, buf, write ? x[2] : sizeof buf);
        if (n < 0)
            return n;
        if ((size_t)n > (write ? x[2] : sizeof buf))
            return -EIO;
    } else if (fl_panel_disconnected(path)) {
        return -ENODEV;
    } else if (write) {
        unsigned v = 0;
        size_t end = x[2] - (buf[x[2]-1] == '\n');
        if (!end)
            return -EINVAL;
        for (size_t i = 0; i < end; ++i) {
            unsigned d = buf[i] - '0';
            if (d > 9 || v > (UINT32_MAX - d) / 10)
                return -EINVAL;
            v = v * 10 + d;
        }
        if (!strcmp(key, "brightness") && v > 255)
            return -EINVAL;
        if (led) {
            atomic_store(&a->value, v);
            atomic_store(&a->stamp, zx_clock_get_monotonic());
        } else {
            if (!guest_fb)
                return -ENODEV;
            int rc;
            if (!strcmp(key, "vsync_enable"))
                rc = fb_vsync_enable(guest_fb, v);
            else if (!strcmp(key, "dfr_target_frame_rate"))
                rc = fb_set_floor(guest_fb, v);
            else if (power) {
                rc = fb_request_blank(guest_fb, v);
                panel_request_note(!strcmp(key, "blank") ? 3 : 4, v, rc);
            } else {
                rc = fb_set_light(guest_fb, v);
                static _Atomic unsigned writes;
                unsigned nwrite = atomic_fetch_add_explicit(&writes, 1, memory_order_relaxed) + 1;
                if (nwrite && (nwrite <= 16 || !(nwrite & (nwrite - 1)))) {
                    unsigned pid, uid, gid;
                    guest_ids(&pid, &uid, &gid);
                    char line[192];
                    int len = snprintf(line, sizeof line,
                                       "FL_BACKLIGHT pid=%u tid=%u ms=%lld path=%s level=%u max=255 rc=%d n=%u\n",
                                       pid, (unsigned)fl_signal_reader(),
                                       (long long)(zx_clock_get_monotonic() / 1000000),
                                       path, v, rc, nwrite);
                    if (len > 0 && (size_t)len < sizeof line)
                        zx_debug_write(line, (size_t)len);
                }
            }
            if (rc)
                return rc;
        }
        n = x[2];
    } else if (!strcmp(key, "vsync_event") || !strcmp(key, "vsync_timestamp")) {
        zx_time_t stamp;
        if (!guest_fb || fb_vsync_time(guest_fb, &stamp))
            return -ENODEV;
        int wait = !strcmp(key, "vsync_event");
        if (wait && !off) {
            int rc = panel_wait_vsync(fd, f, &stamp);
            if (rc)
                return rc;
            lead = description(fd);
#if FL_HOST_DISPLAY
            // Sample real delivery to the HDI reader. Each stamp is the
            // committed panel tick, not the scheduled deadline.
            static _Atomic unsigned reads;
            unsigned sample = atomic_fetch_add_explicit(&reads,1,memory_order_relaxed);
            if (sample < 64 || !(sample % 16)) {
                char line[120];
                int len = snprintf(line,sizeof line,"FL_HDI_TICK n=%u stamp=%ld read=%ld hz=%u\n",
                        sample,(long)(stamp/1000),(long)(zx_clock_get_monotonic()/1000),fb_refresh_hz(guest_fb));
                zx_debug_write(line,len);
            }
#endif
        }
        n = snprintf(buf, sizeof buf, "%s%lld\n", wait ? "VSYNC=" : "", (long long)stamp);
    } else if (!strcmp(key, "vsync_enable") || !strcmp(key, "dfr_target_frame_rate")) {
        return -EACCES;
    } else if (!strcmp(key, "dfr_real_frame_rate")) {
        n = snprintf(buf, sizeof buf, "current screen is powered off or is not a LTPO screen");
    } else if (!strcmp(key, "name") || !strcmp(key, "lcd_model"))
        n = snprintf(buf, sizeof buf, "Zircon scanout\n");
    else if (!strcmp(key, "virtual_size"))
        n = snprintf(buf, sizeof buf, "%u,%u\n", FB_WIDTH, FB_HEIGHT);
    else {
        uint32_t v;
        if (!strcmp(key, "bits_per_pixel"))
            v = 32;
        else if (!strcmp(key, "stride"))
            v = FB_WIDTH * 4;
        else if (!strcmp(key, "max_brightness"))
            v = 255;
        else if (led) {
            v = atomic_load(&a->value);
            // Each colour's contiguous registry order is brightness,
            // max_brightness, delay_on, delay_off. Delays are milliseconds.
            if (!strcmp(key, "brightness") && v) {
                uint64_t on = atomic_load(&a[2].value), off_ms = atomic_load(&a[3].value);
                if (on && off_ms) {
                    uint64_t epoch = atomic_load(&a->stamp);
                    if ((zx_clock_get_monotonic() - epoch) / 1000000 % (on + off_ms) >= on)
                        v = 0;
                }
            }
        } else if (!guest_fb)
            return -ENODEV;
        else if (!strcmp(key, "comp_frame_index")) {
            if (fb_power_word(guest_fb, FB_FRAME_COUNT, &v))
                return -EIO;
        } else if (power) {
            if (fb_power_word(guest_fb, 4, &v))
                return -EIO;
            v = v ? 4 : 0;
        } else {
            if (fb_light(guest_fb, &v))
                return -EIO;
            if (!strcmp(key, "actual_brightness")) {
                uint32_t blank;
                if (fb_power_word(guest_fb, 8, &blank))
                    return -EIO;
                if (blank)
                    v = 0;
            }
        }
        n = snprintf(buf, sizeof buf, "%u\n", v);
    }
    if (!write) {
        if (off >= (size_t)n)
            return 0;
        size_t left = (size_t)n - off;
        n = copyout(x[1], buf + off, x[2] < left ? x[2] : left);
    }
    if (seq && n > 0)
        handles[lead].pos += n;
    return n;
}
