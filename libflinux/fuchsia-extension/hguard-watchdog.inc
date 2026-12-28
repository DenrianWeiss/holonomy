// SPDX-License-Identifier: GPL-2.0-only
#include "hguard-watchdog.h"
static int watchdog_client(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid && hg_watchdog_subject(uid, gid, guest_domain()) && exe_path &&
           !strcmp(exe_path, HG_WD_EXE);
}
static int watchdog_open(void) {
    if (!watchdog_client())
        return -EACCES;
    unsigned value = 0;
    return hub_hg_watchdog(HG_WD_OPEN, &value);
}
static void watchdog_release(unsigned fd) {
    if (handles[fd].flags & 0x200000)
        return;
    FOR_OPEN_FD(unsigned, other, 0) {
        if (other != fd && handles[other].file == &watchdog_node &&
            !(handles[other].flags & 0x200000))
            return;
    }
    unsigned value = 0;
    hub_hg_watchdog(HG_WD_CLOSE, &value);
}
static long watchdog_io(unsigned fd, long nr, const uint64_t *x) {
    unsigned flags = handles[description(fd)].flags;
    if (flags & 0x200000)
        return -EBADF;
    if (!watchdog_client())
        return -EACCES;
    unsigned cmd = x[1], value = 0;
    if (nr == FL_write) {
        if (!(flags & 3))
            return -EBADF;
        if (!x[2])
            return 0;
        // Match Linux MAX_RW_COUNT. Scan bounded chunks without persisting
        // caller bytes or using the guest pointer outside the supervisor.
        size_t len = x[2] > 0x7ffff000 ? 0x7ffff000 : x[2];
        if (x[1] > UINTPTR_MAX - len)
            return -EFAULT;
        for (size_t i = 0; i < len;) {
            char bytes[512];
            size_t count = len - i > sizeof bytes ? sizeof bytes : len - i;
            if (__arch_copy_from_user(bytes, (const void *)(x[1] + i), count))
                return -EFAULT;
            value |= memchr(bytes, 'V', count) != NULL;
            i += count;
        }
        int rc = hub_hg_watchdog(HG_WD_WRITE, &value);
        return rc ? rc : (long)len;
    }
    if (nr != FL_ioctl)
        return nr == FL_read ? -EINVAL : -ESPIPE;
    switch (cmd) {
    case HG_WD_SUPPORT: {
        const struct hg_wd_info info = {.options = 0x8780, .name = "Zircon software watchdog"};
        return copyout(x[2], &info, sizeof info) < 0 ? -EFAULT : 0;
    }
    case HG_WD_OPTIONS: case HG_WD_SET_TIMEOUT: case HG_WD_SET_PRE:
        if (__arch_copy_from_user(&value, (const void *)x[2], sizeof value))
            return -EFAULT;
        break;
    case HG_WD_GET_TIMEOUT: case HG_WD_GET_PRE: case HG_WD_STATUS:
    case HG_WD_BOOT_STATUS: case HG_WD_LEFT: case HG_WD_KEEPALIVE:
        break;
    default:
        return -ENOTTY;
    }
    int rc = hub_hg_watchdog(cmd, &value);
    if (rc || cmd == HG_WD_OPTIONS || cmd == HG_WD_KEEPALIVE)
        return rc;
    return copyout(x[2], &value, sizeof value) < 0 ? -EFAULT : 0;
}
