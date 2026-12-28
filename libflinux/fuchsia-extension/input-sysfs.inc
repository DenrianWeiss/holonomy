// SPDX-License-Identifier: GPL-2.0-only
#include "input-sysfs.h"
static long vi_sys_read(const struct file *f, int fd, long nr, const uint64_t *x) {
    if (nr != FL_read && nr != FL_pread64)
        return -EACCES;
    unsigned lead = description(fd);
    if ((handles[lead].flags & 0x200000) || (handles[lead].flags & 3) == 1)
        return -EBADF;
    const char *suffix = f->path + strlen(VI_SYS "/input");
    unsigned index = *suffix - '0';
    if (index >= VI_MAX || suffix[1] != '/')
        return -ENOENT;
    size_t off = nr == FL_read ? handles[lead].pos : x[3];
    if ((long)off < 0)
        return -EINVAL;
    struct vi_reply rep;
    int rc = hub_input(VI_SYS_CAPS, 0, index, 0, &rep, NULL);
    if (rc < 0)
        return rc;
    char buf[1024];
    int n = vi_sys_text(buf, sizeof buf, index, &rep.caps, suffix+2);
    if (n < 0 || (size_t)n >= sizeof buf)
        return n < 0 ? n : -EOVERFLOW;
    if (off >= (size_t)n || !x[2])
        return 0;
    size_t bytes = n-off < x[2] ? n-off : x[2];
    if (copyout(x[1], buf+off, bytes) < 0)
        return -EFAULT;
    if (nr == FL_read)
        handles[lead].pos += bytes;
    return bytes;
}
