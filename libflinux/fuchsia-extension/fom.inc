// SPDX-License-Identifier: GPL-2.0-only
#include "fom.h"
static const struct file fom_nodes[FOM_LIMIT] = {
    [FOM_DIRECTORY] = {"/proc/sys/fs/fom", NULL, 0, 0040555},
    [FOM_MODE] = {"/proc/sys/fs/fom/mode", NULL, 0, 0100600},
    [FOM_PATH] = {"/proc/sys/fs/fom/anon_path", NULL, 0, 0100600},
};

static unsigned fom_index(const struct file *file) {
    for (unsigned i = 1; i < FOM_LIMIT; ++i)
        if (file == &fom_nodes[i])
            return i;
    return 0;
}
static const struct file *fom_lookup(const char *path) {
    if (!strncmp(path, "/proc/sys/fs/fom", sizeof "/proc/sys/fs/fom" - 1))
        for (unsigned i = 1; i < FOM_LIMIT; ++i)
            if (!strcmp(path, fom_nodes[i].path))
                return &fom_nodes[i];
    return NULL;
}
static int fom_monitor(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid && fom_service(uid, gid, guest_domain()) && exe_path && !strcmp(exe_path, FOM_EXE);
}
static int fom_init(void) {
    return initial_task() || init_context_writer();
}
static int fom_chown(const struct file *node, unsigned uid, unsigned gid) {
    if (!fom_init())
        return -EPERM;
    struct fom_op op = {.node = fom_index(node), .action = FOM_CHOWN, .uid = uid, .gid = gid};
    return hub_fom(&op);
}
static int fom_access(const struct file *file, unsigned want, int flags) {
    if (!want)
        return 0;
    if (file != &fom_nodes[FOM_DIRECTORY] && !fom_init() && !fom_monitor())
        return -EACCES;
    struct fom_op op = {.node = fom_index(file), .action = FOM_STAT};
    int rc = hub_fom(&op);
    return rc ? rc : access_mode_as(file, want, flags, op.uid, op.gid);
}
static long fom_io(unsigned node, int fd, long nr, uint64_t *x) {
    unsigned index = description(fd);
    unsigned flags = handles[index].flags;
    int write = nr == FL_write || nr == FL_pwrite64 || nr == FL_ioctl;
    if ((flags & 0x200000) || (write ? !(flags & 3) : (flags & 3) == 1))
        return -EBADF;
    if (!fom_monitor() && !fom_init())
        return -EACCES;
    struct fom_op op = {.node = node};
    if (nr == FL_ioctl) {
        if (node != FOM_PATH || (unsigned)x[1] != FOM_ADD_PATH)
            return -ENOTTY;
        if (__arch_copy_from_user(op.path, (const void *)x[2], sizeof op.path))
            return -EFAULT;
        op.action = FOM_ADD;
        return hub_fom(&op);
    }
    if (node != FOM_MODE)
        return node == FOM_DIRECTORY ? -EISDIR : -EINVAL;
    int sequential = nr == FL_write || nr == FL_read;
    size_t off = sequential ? handles[index].pos : x[3];
    if ((int64_t)off < 0)
        return -EINVAL;
    if (!x[2])
        return 0;
    char buffer[12];
    size_t n = x[2];
    if (write) {
        if (off || n >= sizeof buffer)
            return -EINVAL;
        if (__arch_copy_from_user(buffer, (const void *)x[1], n))
            return -EFAULT;
        int rc = fom_parse_mode(buffer, n, &op.value);
        if (rc)
            return rc;
        op.action = FOM_WRITE_MODE;
        rc = hub_fom(&op);
        if (rc)
            return rc;
    } else {
        op.action = FOM_READ_MODE;
        int rc = hub_fom(&op);
        if (rc)
            return rc;
        size_t len = snprintf(buffer, sizeof buffer, "%u\n", op.value);
        if (off >= len)
            return 0;
        if (n > len - off)
            n = len - off;
        if (copyout(x[1], buffer + off, n) < 0)
            return -EFAULT;
    }
    if (sequential)
        handles[index].pos += n;
    return n;
}
