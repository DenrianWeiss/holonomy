// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <string.h>
// OH storage_daemon/storage_user_path.json. This authorizes publication
// of directory metadata only. Mounts and files remain provider-owned.
static inline int storage_mount_tree(const char *path) {
    static const char *const roots[] = {"/mnt/data", "/mnt/user", "/mnt/hmdfs",
                                        "/mnt/share", "/storage/media", "/storage/cloud"};
    for (unsigned i = 0; i < sizeof roots / sizeof roots[0]; ++i) {
        size_t n = strlen(roots[i]);
        if (strncmp(path, roots[i], n))
            continue;
        const char *p = path + n;
        if (!*p)
            return (int)i + 1;
        if (*p++ != '/')
            continue;
        const char *user = p;
        unsigned uid = 0;
        while (*p >= '0' && *p <= '9') {
            unsigned digit = (unsigned)(*p - '0');
            if (uid > (2147483647u - digit) / 10)
                return 0;
            uid = uid * 10 + digit;
            ++p;
        }
        if (p == user || (p > user + 1 && *user == '0'))
            return 0;
        while (*p) {
            if (*p++ != '/' || !*p || *p == '/' ||
                (*p == '.' && (!p[1] || p[1] == '/' ||
                 (p[1] == '.' && (!p[2] || p[2] == '/')))))
                return 0;
            while (*p && *p != '/')
                ++p;
        }
        return (int)i + 1;
    }
    return 0;
}

static inline int storage_directory_scope(int storage, const char *path, const char *dest) {
    if (!strncmp(path, "/data/", 6))
        return !dest || !strncmp(dest, "/data/", 6);
    int root = storage ? storage_mount_tree(path) : 0;
    if (!root || !dest)
        return root != 0;
    if (root != storage_mount_tree(dest))
        return 0;
    // A rename must stay under the same numeric user, not just the same
    // filesystem. Keep the tree roots fixed (both prefixes have two parts).
    const char *src = strchr(strchr(path + 1, '/') + 1, '/');
    const char *dst = strchr(strchr(dest + 1, '/') + 1, '/');
    if (!src || !dst)
        return 0;
    size_t n = strcspn(src + 1, "/") + 1;
    return src[n] == '/' && !strncmp(src, dst, n) && dst[n] == '/';
}
