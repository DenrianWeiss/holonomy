// SPDX-License-Identifier: GPL-2.0-only
#include "bbox-memcheck.h"
static long (*bbox_native_ioctl)(void *, unsigned, unsigned long);
static void bbox_volume_bind(void *kernel) {
    // The exported memcheck_ioctl ignores its file argument. Build its
    // complete private input locally instead of forwarding guest bytes.
    bbox_native_ioctl = dlsym(kernel, "memcheck_ioctl");
}
static int bbox_volume_control(uint64_t id, uint64_t off, void *dst, size_t len) {
    if (!dst || !bbox_volume_valid(id, off, len))
        return -EINVAL;
    if (!bbox_native_ioctl)
        return -EOPNOTSUPP;
    int get = id == BBOX_SLAB || id == BBOX_BUDDY;
    struct {
        struct bbox_command c;
        char text[BBOX_REPLY];
    } packet = {.c = {.magic = BBOX_MEM_MAGIC, .command = get ? BBOX_GET : BBOX_SET,
                     .type = id, .limit = off, .size = sizeof packet}};
    long rc = bbox_native_ioctl(NULL, BBOX_CMD_INFO, (unsigned long)&packet);
    if (rc)
        return rc < 0 && rc >= -4095 ? (int)rc : -EIO;
    if (packet.c.size != sizeof packet.text)
        return -EIO;
    // Both GET formats are ASCII, either "pages" or "kB,kB". Do not
    // relay an arbitrary buffer even if a different driver is installed.
    size_t n = 0;
    if (get) {
        for (unsigned field = 0; field < (id == BBOX_SLAB ? 2u : 1u); ++field) {
            if (field && (n >= len || packet.text[n++] != ','))
                return -EIO;
            size_t start = n;
            while (n < len && packet.text[n] >= '0' && packet.text[n] <= '9')
                ++n;
            if (n == start || n - start > 20)
                return -EIO;
        }
        if (n >= len || packet.text[n])
            return -EIO;
    }
    memset(dst, 0, len);
    memcpy(dst, packet.text, n);
    return 0;
}
