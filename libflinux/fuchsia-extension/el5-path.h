// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>

// OH appspawn sandbox_shared_mount.cpp and BMS's signed 32-bit userId.
// Classify a resolved, NUL-terminated directory name only. The caller still
// verifies the inode, owner, policy and service lease. Never normalize an
// untrusted alias into an eligible target here.
static inline unsigned fl_el5_target(const char *path) {
    static const char prefix[] = "/data/app/el5/";
    if (!path || strncmp(path, prefix, sizeof prefix - 1))
        return 0;
    const char *p = path + sizeof prefix - 1;
    if (*p < '0' || *p > '9' || (*p == '0' && p[1] != '/'))
        return 0;
    uint32_t user = 0;
    do {
        unsigned digit = (unsigned)(*p++ - '0');
        if (user > ((uint32_t)INT32_MAX - digit) / 10)
            return 0;
        user = user * 10 + digit;
    } while (*p >= '0' && *p <= '9');
    if (*p++ != '/')
        return 0;
    unsigned kind;
    if (!strncmp(p, "base/", 5)) {
        kind = 1;
        p += 5;
    } else if (!strncmp(p, "database/", 9)) {
        kind = 2;
        p += 9;
    } else if (!strncmp(p, "group/", 6)) {
        kind = 3;
        p += 6;
    } else {
        return 0;
    }
    // Bundle and group identifiers are opaque ext4 components. Enforce
    // NAME_MAX in bytes without assuming a particular UUID representation.
    if (!*p || (*p == '.' && (!p[1] || (p[1] == '.' && !p[2]))))
        return 0;
    for (unsigned i = 0; p[i]; ++i)
        if (i == 255 || p[i] == '/')
            return 0;
    return kind;
}
