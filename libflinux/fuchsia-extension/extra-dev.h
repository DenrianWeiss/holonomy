// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>
// A board can supply physical power state, suspend, and a trusted mapping
// from HDF service names to driver modules. Nothing is loaded from a raw path.
int fl_board_hdf_display_state(unsigned *) __attribute__((weak));
int fl_board_hdf_suspend(unsigned) __attribute__((weak));
int fl_board_hdf_resolve(const char *, char *, size_t) __attribute__((weak));
int fl_board_hdf_loaded(const char *) __attribute__((weak));
#define FL_EXTRA_DEVS \
    {"/dev/dev_mgr", NULL, 0, 0020660}, \
    {"/dev/hdf_input_host", NULL, 0, 0020660}, \
    {"/dev/hdf_misc_vibrator", NULL, 0, 0020660}, \
    {"/dev/haptics", NULL, 0, 0020660}, \
    {"/dev/qos_sched_ctrl", NULL, 0, 0020644}, \
    {"/sys/class/leds/vibrator", NULL, 0, 0040755}, \
    {"/sys/class/leds/vibrator/duration", NULL, 4096, 0100664}, \
    {"/sys/class/leds/vibrator/activate", NULL, 4096, 0100664}, \
    {"/sys/class/leds/vibrator/state", NULL, 4096, 0100644},
#define FL_EXTRA_INPUT(n) {"/dev/hdf_input_event" #n, NULL, 0, 0020660},
static inline int extra_input_index(const struct file *f) {
    if (f && f->path && f->mode >> 12 == 2 && !strcmp(f->path, "/dev/hdf_kevent"))
        return 5; // after three input devices and their host
    if (!f || !f->path || f->mode >> 12 != 2 || strncmp(f->path, "/dev/hdf_input_", 15))
        return 0;
    const char *p = f->path + 15;
    if (!strcmp(p, "host"))
        return 4;
    return !strncmp(p, "event", 5) && p[5] >= '1' && p[5] <= '3' && !p[6] ? p[5] - '0' : 0;
}
static inline int extra_dev_is(const struct file *f) {
    if (!f || !f->path)
        return 0;
    if (f->mode >> 12 == 8)
        return !strncmp(f->path, "/sys/class/leds/vibrator/", sizeof("/sys/class/leds/vibrator/") - 1);
    return f->mode >> 12 == 2 && (extra_input_index(f) ||
        !strcmp(f->path, "/dev/dev_mgr") || !strcmp(f->path, "/dev/hdf_misc_vibrator") || !strcmp(f->path, "/dev/haptics") ||
        !strcmp(f->path, "/dev/qos_sched_ctrl"));
}
// Board driver owns the selected namespace and must use guest uaccess.
long fl_board_extra_dev(const char *path, unsigned fd, long nr, const uint64_t *args)
    __attribute__((weak));
long extra_dev_io(const struct file *, unsigned, long, const uint64_t *);
