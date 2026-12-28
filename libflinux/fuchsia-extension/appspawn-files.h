// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <string.h>

// Classify only the resolved provider name. A hit on the public mount is
// not a grant to open it. Keep sandbox/guest paths out of the log.
enum spawn_so_area { SO_OTHER, SO_PUBLIC_BUNDLE, SO_IMAGE, SO_SANDBOX, SO_AREA_COUNT };
static inline unsigned spawn_so_area(const char *path, size_t size) {
    if (size < 4 || path[0] != '/' || memcmp(path + size - 3, ".so", 3))
        return SO_OTHER;
#define SO_PREFIX(prefix) (size >= sizeof(prefix)-1 && !memcmp(path, prefix, sizeof(prefix)-1))
    if (SO_PREFIX("/data/app/el1/bundle/public/"))
        return SO_PUBLIC_BUNDLE;
    if (SO_PREFIX("/system/") || SO_PREFIX("/vendor/"))
        return SO_IMAGE;
    if (SO_PREFIX("/mnt/sandbox/") || SO_PREFIX("/data/storage/"))
        return SO_SANDBOX;
#undef SO_PREFIX
    return SO_OTHER;
}
static inline unsigned spawn_so_result(long rc) {
    if (rc >= 0)
        return 0;
    if (rc == -ENOENT)
        return 1;
    if (rc == -EACCES || rc == -EPERM)
        return 2;
    return 3;
}

// Strict soname whitelist for loader diagnostics: lib[A-Za-z0-9_.+-]{1,60}.so.
static inline int spawn_so_char_ok(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '+' || c == '-';
}
static inline const char *spawn_so_basename(const char *path) {
    if (!path)
        return NULL;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    size_t len = strlen(base);
    if (len < 7 || len > 66 || memcmp(base, "lib", 3) || memcmp(base + len - 3, ".so", 3))
        return NULL;
    for (size_t i = 3; i < len - 3; ++i)
        if (!spawn_so_char_ok((unsigned char)base[i]))
            return NULL;
    return base;
}
struct fl_so_miss_entry { unsigned pid; char name[67]; };
// Records (pid, base) once; per-process cap of 32 distinct basenames.
static inline int fl_so_miss_first(struct fl_so_miss_entry *tab, unsigned cap,
                                  unsigned pid, const char *base) {
    if (!tab || !cap || !base || !base[0])
        return 0;
    unsigned used = 0;
    for (unsigned i = 0; i < cap; ++i) {
        if (tab[i].name[0] && tab[i].pid == pid) {
            if (!strcmp(tab[i].name, base))
                return 0;
            ++used;
        }
    }
    if (used >= 32)
        return 0;
    for (unsigned i = 0; i < cap; ++i) {
        if (!tab[i].name[0]) {
            tab[i].pid = pid;
            size_t n = strlen(base);
            if (n > 66)
                n = 66;
            memcpy(tab[i].name, base, n);
            tab[i].name[n] = 0;
            return 1;
        }
    }
    return 0;
}
