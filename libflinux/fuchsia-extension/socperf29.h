// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stddef.h>
#include <string.h>

// A native provider returns the byte count or Linux errno. Store receives
// a private NUL-terminated copy and the original count. Show must stay
// within capacity. No guest pointers or physical clocks in the VM backend.
long fl_board_socperf_attr(const char *, int, char *, size_t) __attribute__((weak));

static inline int socperf_path(const char *path) {
    static const char *const roots[] = {
        "/sys/devices/system/cpu/cpufreq/", "/sys/devices/system/cpu/core_ctl/",
        "/sys/devices/system/cpu/mips_mem/", "/sys/class/devfreq/", "/sys/kernel/eas/",
    };
    for (size_t i = 0; i < sizeof roots / sizeof *roots; i++)
        if (!strncmp(path, roots[i], strlen(roots[i])))
            return 1;
    return !strcmp(path, "/sys/devices/virtual/thermal/thermal_zone1/sustainable_power");
}

// show() may append one LF. store() consumes exactly the caller's count.
// The shared slot is also read as a C string by other supervisors.
static inline int vx_text_line(char *dst, size_t cap, const char *src, size_t bytes) {
    if (!bytes || memchr(src, 0, bytes))
        return -EINVAL;
    while (bytes && (src[bytes - 1] == '\n' || src[bytes - 1] == '\r'))
        --bytes;
    if (!bytes)
        return -EINVAL;
    if (cap < 2 || bytes > cap - 2)
        return -E2BIG;
    memcpy(dst, src, bytes);
    dst[bytes] = '\n';
    dst[bytes + 1] = 0;
    return (int)bytes + 1;
}
