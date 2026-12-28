// SPDX-License-Identifier: GPL-2.0-only
#include "hguard.h"
static const struct file hguard_nodes[HG_COUNT] = {
    [HG_TIMEOUT] = {"/proc/sys/kernel/hung_task_timeout_secs", NULL, 0, 0100644},
    [HG_HM] = {"/proc/sys/hguard/user_list", NULL, 0, 0100600},
    [HG_LINUX] = {"/sys/kernel/hungtask/userlist", NULL, 0, 0100600},
};
static const struct file *hguard_lookup(const char *path) {
    if (!strcmp(path, hguard_nodes[HG_TIMEOUT].path))
        return &hguard_nodes[HG_TIMEOUT];
    if (!strcmp(path, hguard_nodes[HG_HM].path))
        return &hguard_nodes[HG_HM];
    if (!strcmp(path, hguard_nodes[HG_LINUX].path))
        return &hguard_nodes[HG_LINUX];
    return NULL;
}
static unsigned hguard_index(const struct file *node) {
    if (node == &hguard_nodes[HG_TIMEOUT])
        return HG_TIMEOUT;
    return node == &hguard_nodes[HG_HM] ? HG_HM : node == &hguard_nodes[HG_LINUX] ? HG_LINUX : 0;
}
static int hguard_subject(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (!exe_path)
        return 0;
    switch (hg_role(pid, uid, guest_domain())) {
    case HG_FOUNDATION: case HG_MEDIA: return !strcmp(exe_path, "/system/bin/sa_main");
    case HG_INIT: return initial_task();
    case HG_APP: return !strcmp(exe_path, "/system/bin/appspawn") || !strcmp(exe_path, "/system/bin/cjappspawn");
    case HG_WEB: return !strcmp(exe_path, "/system/bin/nwebspawn");
    case HG_HYBRID: return !strcmp(exe_path, "/system/bin/hybridspawn");
    default: return 0;
    }
}
static int hguard_set(const struct file *file, int chmod, unsigned value, unsigned gid) {
    if (!initial_task() && !init_context_writer())
        return -EPERM;
    struct hg_item item = {.node = hguard_index(file), .action = chmod ? HG_CHMOD : HG_CHOWN,
                           .value = value, .gid = chmod ? 0 : gid};
    return hub_hguard(&item);
}
static int hguard_sysctl_writer(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return !uid && exe_path && !strcmp(exe_path, "/system/bin/init") &&
           (initial_task() || init_context_writer() || !strcmp(guest_domain(), "u:r:chipset_init:s0"));
}
static long hguard_sysctl_io(long nr, int fd, uint64_t *x) {
    unsigned index = description(fd), flags = handles[index].flags;
    int write = nr == FL_write || nr == FL_pwrite64;
    if ((flags & 0x200000) || (write ? !(flags & 3) : (flags & 3) == 1))
        return -EBADF;
    if (!x[2])
        return 0;
    int sequential = nr == FL_write || nr == FL_read;
    size_t off = sequential ? handles[index].pos : x[3], n = x[2];
    if ((int64_t)off < 0)
        return -EINVAL;
    char text[12];
    struct hg_item op = {.node = HG_TIMEOUT, .action = HG_COMMAND,
                         .gid = write ? HG_TIMEOUT_SET : HG_TIMEOUT_GET};
    if (write) {
        if (!hguard_sysctl_writer())
            return -EACCES;
        if (off || n >= sizeof text)
            return -EINVAL;
        if (__arch_copy_from_user(text, (const void *)x[1], n))
            return -EFAULT;
        int rc = hg_parse_timeout(text, n, &op.value);
        if (rc)
            return rc;
    }
    int rc = hub_hguard(&op);
    if (rc)
        return rc;
    if (!write) {
        size_t len = snprintf(text, sizeof text, "%u\n", op.value);
        if (off >= len)
            return 0;
        if (n > len - off)
            n = len - off;
        if (copyout(x[1], text + off, n) < 0)
            return -EFAULT;
    }
    if (sequential)
        handles[index].pos += n;
    return n;
}
static int hguard_access(const struct file *file, unsigned want, int flags) {
    if (!want)
        return 0;
    if (file == &hguard_nodes[HG_TIMEOUT])
        return (want & 1) || ((want & 2) && !hguard_sysctl_writer()) ? -EACCES : 0;
    if (!hguard_subject())
        return -EACCES;
    struct hg_item item = {.node = hguard_index(file), .action = HG_META};
    int rc = hub_hguard(&item);
    if (rc)
        return rc;
    struct file actual = *file;
    actual.mode = 0100000 | item.value;
    return access_mode_as(&actual, want, flags, 0, item.gid);
}
static long hguard_io(const struct file *file, long nr, int fd, uint64_t *x) {
    if (file == &hguard_nodes[HG_TIMEOUT])
        return hguard_sysctl_io(nr, fd, x);
    unsigned flags = handles[description(fd)].flags;
    if ((flags & 0x200000) || !(flags & 3))
        return -EBADF;
    if (nr != FL_write)
        return -EOPNOTSUPP;
    if (!hguard_subject())
        return -EACCES;
    struct hg_item item = {.node = hguard_index(file), .action = HG_COMMAND};
    size_t n = x[2];
    if (!n || n >= sizeof item.command)
        return -EINVAL;
    if (__arch_copy_from_user(item.command, (const void *)x[1], n))
        return -EFAULT;
    if (memchr(item.command, 0, n))
        return -EINVAL;
    int rc = hub_hguard(&item);
    return rc ? rc : (long)n;
}
