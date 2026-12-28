// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <string.h>
// Keep the parent outside /sys/devices/virtual/input. These are bus devices.
#define VI_BUS "/sys/devices/platform/virtio-input"
#define VI_SYS VI_BUS "/input"
#define VI_REL "../../devices/platform/virtio-input/input"
#define VI_CLASS "/sys/class/input"
#define VI_DIR(p) {p, NULL, 0, 0040555},
#define VI_FILE(p) {p, NULL, 4096, 0100444},
#define VI_LINK(p,to) {p, (const unsigned char *)(to), sizeof(to)-1, 0120777},
#define VI_ROOTS VI_DIR("/sys/dev") VI_DIR("/sys/dev/char") VI_DIR(VI_CLASS) VI_DIR(VI_BUS) VI_DIR(VI_SYS)
#define VI_NODE(n,m) \
    VI_DIR(VI_SYS "/input" n) \
    VI_DIR(VI_SYS "/input" n "/event" n) \
    VI_LINK("/sys/dev/char/13:" m, VI_REL "/input" n "/event" n) \
    VI_LINK(VI_CLASS "/event" n, VI_REL "/input" n "/event" n) \
    VI_LINK(VI_CLASS "/input" n, VI_REL "/input" n) \
    VI_LINK(VI_SYS "/input" n "/event" n "/device", "..") \
    VI_LINK(VI_SYS "/input" n "/event" n "/subsystem", "../../../../../../class/input") \
    VI_LINK(VI_SYS "/input" n "/subsystem", "../../../../../class/input") \
    VI_LINK(VI_SYS "/input" n "/device", "../..") \
    VI_FILE(VI_SYS "/input" n "/event" n "/dev") \
    VI_FILE(VI_SYS "/input" n "/event" n "/uevent") \
    VI_FILE(VI_SYS "/input" n "/uevent") \
    VI_FILE(VI_SYS "/input" n "/name") \
    VI_FILE(VI_SYS "/input" n "/phys") \
    VI_FILE(VI_SYS "/input" n "/uniq") \
    VI_FILE(VI_SYS "/input" n "/properties") \
    VI_DIR(VI_SYS "/input" n "/id") \
    VI_FILE(VI_SYS "/input" n "/id/bustype") VI_FILE(VI_SYS "/input" n "/id/vendor") \
    VI_FILE(VI_SYS "/input" n "/id/product") VI_FILE(VI_SYS "/input" n "/id/version") \
    VI_DIR(VI_SYS "/input" n "/capabilities") \
    VI_FILE(VI_SYS "/input" n "/capabilities/ev") VI_FILE(VI_SYS "/input" n "/capabilities/key") \
    VI_FILE(VI_SYS "/input" n "/capabilities/rel") VI_FILE(VI_SYS "/input" n "/capabilities/abs") \
    VI_FILE(VI_SYS "/input" n "/capabilities/msc") VI_FILE(VI_SYS "/input" n "/capabilities/led") \
    VI_FILE(VI_SYS "/input" n "/capabilities/snd") VI_FILE(VI_SYS "/input" n "/capabilities/sw") \
    VI_FILE(VI_SYS "/input" n "/capabilities/ff")
#define VI_ROWS(a) (sizeof((const struct file[]){a})/sizeof(struct file))

// All targets are relative, as in Linux sysfs. Resolve only the trusted
// registry links here, never arbitrary path components from a guest.
static inline int vi_resolve_link(char path[512], char *end, const struct file *link) {
    const char *target = (const char *)link->data;
    char *base = end;
    do {
        while (base > path && base[-1] != '/') --base;
        if (base <= path) return -1;
        --base;
        if (strncmp(target, "..", 2) || (target[2] && target[2] != '/')) break;
        target += target[2] ? 3 : 2;
    } while (1);
    size_t prefix = (size_t)(base-path);
    size_t n = strlen(target);
    size_t tail = strlen(end)+1;
    if (prefix + !!n + n + tail > 512) return -1;
    memmove(base+!!n+n, end, tail);
    if (n) {
        *base++ = '/';
        memcpy(base, target, n);
    }
    return 0;
}
