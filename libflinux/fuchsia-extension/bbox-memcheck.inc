// SPDX-License-Identifier: GPL-2.0-only
#include "bbox-memcheck.h"
static long bbox_memcheck(uintptr_t arg, unsigned pid, unsigned uid) {
    struct bbox_command cmd = {0};
    if (!bbox_authorized(uid, guest_domain(), 0))
        return -EPERM;
    if (!arg)
        return -EINVAL;
    if (__arch_copy_from_user(&cmd, (void *)arg, sizeof cmd))
        return -EFAULT;
    if (cmd.command == BBOX_SET && !bbox_authorized(uid, guest_domain(), 1))
        return -EPERM;
    int rc = bbox_command_check(&cmd);
    if (!rc && arg > UINTPTR_MAX - cmd.size)
        return -EFAULT;
    char reply[BBOX_REPLY] = {0};
    if (!rc) {
#if defined(FL_CORE_IMAGES) || defined(FL_BBOX_TEST_BACKEND)
        rc = hub_bbox_memcheck(cmd.type, cmd.command == BBOX_SET ? cmd.limit : 0, reply);
#else
        rc = -ENODEV;
#endif
    }
    // Native memcheck_send_msg_to_user copies exactly size - sizeof(cmd)
    // bytes from a zero-initialized buffer, then reports that payload size.
    // Preserve the caller's own header fields without a 10 MiB staging VMO.
    if (!rc) {
        static const char zero[4096];
        cmd.size -= sizeof cmd;
        const char *end = memchr(reply, 0, sizeof reply);
        if (!end)
            return -EIO;
        size_t n = end - reply;
        if (n >= cmd.size)
            return -ENOSPC;
        uintptr_t data = arg + sizeof cmd;
        if (n && copyout(data, reply, n) < 0)
            return -EFAULT;
        while (n < cmd.size) {
            size_t chunk = cmd.size - n;
            if (chunk > sizeof zero)
                chunk = sizeof zero;
            if (copyout(data + n, zero, chunk) < 0)
                return -EFAULT;
            n += chunk;
        }
        if (copyout(arg, &cmd, sizeof cmd) < 0)
            return -EFAULT;
    }
    if (cmd.magic == BBOX_MEM_MAGIC && cmd.command <= BBOX_DETAIL) {
        // Identify missing producers without logging PIDs from the request,
        // limits, timestamps, stack data, or any returned counter values.
        DP_GUARD();
        struct bbox_state *s = &dp_state->bbox;
        unsigned seq = ++s->mem_requests;
        if (seq <= 16 || !(seq & (seq - 1)))
            bbox_report(s, "memcheck", pid, 0, cmd.type, cmd.command, 0, -rc, NULL, 0, 0);
    }
    return rc;
}
