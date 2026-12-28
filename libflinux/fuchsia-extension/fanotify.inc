// SPDX-License-Identifier: GPL-2.0-only
// AArch64 Linux 6.6 fanotify, DFID_NAME and read-only FAN_CLASS_CONTENT.
// Only the indexed workspace has directory mutation hooks and exportable ids.
#include "fanotify-flags.h"
static long fan_open(unsigned flags, unsigned mode) {
    long vrc = fan_init_flags_check(flags, mode, guest_mount_capable());
    if (vrc)
        return vrc;
    int admin = guest_mount_capable();
    int fd = fd_find(3, 0);
    if ((unsigned)fd >= guest_nofile_limit())
        return -EMFILE;
    zx_handle_t event = 0;
    int group = hub_fan(HF_OPEN, 0, flags | (admin ? 0x80000000u : 0), mode,
                        NULL, NULL, NULL, &event);
    if (group < 0)
        return group;
    fd_set_file(fd, &fan_node);
    handles[fd].event = event;
    handles[fd].kind = group;
    handles[fd].flags = 2 | ((flags & 2) ? 0x800 : 0);
    handles[fd].cloexec = flags & 1;
    return fd;
}
static int fan_mark_call(uint64_t *x) {
    int fd = x[0];
    if (by_fd(fd) != &fan_node)
        return by_fd(fd) ? -EINVAL : -EBADF;
    unsigned flags = x[1], group = handles[fd].kind;
    int content = hub_fan(HF_CLASS, group, 0, 0, NULL, NULL, NULL, NULL);
    if (content < 0)
        return content;
    if ((flags & ~0x7ffu) || (flags & 0x110) == 0x110 ||
        ((flags & 0x83) != 1 && (flags & 0x83) != 2 && (flags & 0x83) != 128))
        return -EINVAL;
    if ((flags & 0x110) && !guest_mount_capable())
        return -EPERM;
    if (flags & 16)
        return content ? -EOPNOTSUPP : -EINVAL;
    if (content && (flags & 256))
        return -EOPNOTSUPP;
    if ((flags & ~256u) == 128)
        return hub_fan(HF_MARK, group, flags, 0, NULL, NULL, NULL, NULL);
    if (flags & ~0x10fu)
        return -EOPNOTSUPP;
    if (!x[2] || (x[2] & ~0x58079fffULL))
        return -EINVAL;
    if (content) {
        if (!(x[2] & HF_PERMS) || (x[2] & ~(uint64_t)(HF_PERMS | 0x08000000u)))
            return -EOPNOTSUPP;
    } else if (x[2] & ~0x48000fffULL)
        return -EOPNOTSUPP;
    if (!content && !(x[2] & 0xfff) && (flags & 1))
        return -EINVAL;
    char path[512];
    const struct file *file;
    if (x[4] || (int)x[3] == -100) {
        int rc = x[4] ? pathname(path, x[4]) : (strcpy(path, "."), 0);
        if (!rc)
            rc = resolve_at(x[3], path);
        if (!rc)
            rc = expand_links(path, !(flags & 4));
        if (rc)
            return rc;
        file = flags & 4 ? lookup_link(path) : lookup(path);
        if (!file && storage_tree(path))
            file = workspace(path, 0);
        if (!file && content && storage_tree(path))
            file = import_wsfile(path);
        if (!file && storage_tree(path))
            file = import_dir(path);
        if (!file)
            return -ENOENT;
    } else {
        file = by_fd(x[3]);
        if (!file)
            return -EBADF;
    }
    if (content) {
        if (flags & 8 && file->mode >> 12 != 4)
            return -ENOTDIR;
        if (!wsfile_shareable(file->path) ||
            (file->mode >> 12 == 4 ? !(x[2] & 0x08000000u) :
             file->mode >> 12 != 8 || !backing(file) || (x[2] & 0x08000000u)))
            return -EOPNOTSUPP;
    } else if (file->mode >> 12 != 4)
        return flags & 8 ? -ENOTDIR : -EOPNOTSUPP;
    if (!storage_tree(file->path) || shm_pool(file->path))
        return -EOPNOTSUPP;
    int rc = access_node(file, 4, 0x200 | (x[4] ? 0 : 0x1000));
    if (rc)
        return rc;
    struct hub_dir dir;
    if (!(flags & 256) && guest_mount_capable() && hub_directory_lookup(file->path, &dir)) {
        rc = access_mode_as(&(struct file){.mode = dir.mode}, 4, 0x200, dir.uid, dir.gid);
        if (rc)
            return rc;
        flags |= 0x80000000u;
    }
    if (content)
        flags |= 0x80000000u;
    return hub_fan(HF_MARK, group, flags, x[2], file->path, NULL, NULL, NULL);
}
// Only assigned internally to ordinary event-file descriptions. dup copies
// kind. Suppress permission recursion on reads of the event descriptor.
enum { FAN_EVENT_FILE = 0x46414e46 };
static uint64_t fan_identity(const struct file *f) {
    zx_info_handle_basic_t info;
    zx_handle_t vmo = backing(f);
    return !vmo || zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ?
        0 : info.koid;
}

static int fan_mediate(const struct file *file, unsigned mask, int fd) {
    if (!file || file->mode >> 12 != 8 || !wsfile_shareable(file->path) ||
        shm_pool(file->path) || (fd >= 0 && handles[fd].kind == FAN_EVENT_FILE))
        return 0;
    char path[512];
    strcpy(path, file->path);
    uint64_t koid = fan_identity(file);
    unsigned after = 0;
    for (;;) {
        struct hub_fan_record identity = {.mask = koid};
        zx_handle_t wait = 0;
        int rc = hub_fan(HF_PERMISSION, after, 0, mask, path, NULL, &identity, &wait);
        if (rc <= 0)
            return rc;
        after = rc;
        zx_signals_t seen = 0;
        guest_wait_unlock();
        int status = zx_object_wait_one(wait, ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1 |
                                        ZX_EVENTPAIR_PEER_CLOSED, ZX_TIME_INFINITE, &seen);
        zx_handle_close(wait);
        guest_wait_lock();
        if (status || !(seen & (ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1)))
            return -EIO;
        if (seen & ZX_USER_SIGNAL_1)
            return -EPERM;
        if ((fd >= 0 && by_fd(fd) != file) || workspace(path, 0) != file ||
            fan_identity(file) != koid)
            return -ESTALE;
    }
}

// Count real event deliveries and successful/failed responses separately.
// IDs only, never the watched name or caller data.
static void fan_trace(unsigned group, int fd, unsigned answer, int rc) {
#ifdef FL_CORE_IMAGES
    static unsigned samples[3][2];
    unsigned n = ++samples[answer][!!rc];
    if (!(n & (n - 1))) {
        char line[144];
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        snprintf(line, sizeof line, "FL_FAN_EVENT pid=%u group=%u fd=%d answer=%u rc=%d n=%u\n",
                 pid, group, fd, answer, rc, n);
        zx_debug_write(line, strlen(line));
    }
#else
    (void)group; (void)fd; (void)answer; (void)rc;
#endif
}

static long fan_answer(int fd, uintptr_t addr, size_t count) {
    struct { int32_t fd; uint32_t response; } reply;
    if (count < sizeof reply)
        return -EINVAL;
    if (__arch_copy_from_user(&reply, (void *)addr, sizeof reply))
        return -EFAULT;
    if (reply.fd < 0 || (reply.response != 1 && reply.response != 2))
        return -EINVAL;
    int rc = hub_fan(HF_ANSWER, handles[fd].kind, reply.response, reply.fd,
                     NULL, NULL, NULL, NULL);
    fan_trace(handles[fd].kind, reply.fd, reply.response, rc);
    return rc ? rc : (long)sizeof reply;
}

static int fan_install_event(const struct hub_fan_record *e) {
    if (e->fd < 3 || (unsigned)e->fd >= guest_nofile_limit() ||
        by_fd(e->fd) || installed_linux_fd(e->fd))
        return -EMFILE;
    if (!memchr(e->name, 0, sizeof e->name) || !wsfile_shareable(e->name))
        return -ESTALE;
    uint64_t koid;
    memcpy(&koid, e->id, sizeof koid);
    struct file *f = workspace(e->name, 0);
    if (!f)
        f = import_wsfile(e->name);
    if (!koid || !f || f->mode >> 12 != 8 || fan_identity(f) != koid)
        return -ESTALE;
    int rc = access_node(f, 4, 0x200);
    if (rc)
        return rc;
    fd_set_file(e->fd, f);
    handles[e->fd].kind = FAN_EVENT_FILE;
    handles[e->fd].flags = guest_open_flags(e->format) & ~0x80000u;
    handles[e->fd].cloexec = !!(e->format & 0x80000);
    handles[e->fd].pos = 0;
    return 0;
}

static long fan_read(int fd, uintptr_t dest, size_t count) {
    size_t used = 0;
    unsigned group = handles[fd].kind;
    while (used < count) {
        struct hub_fan_record e;
        size_t left = count - used;
        unsigned candidate = fd_find(3, 0);
        int rc;
        for (;;) {
            rc = hub_fan(HF_READ, group, left > sizeof e ? sizeof e : left,
                         candidate < guest_nofile_limit() ? candidate : 0, NULL, NULL, &e, NULL);
            if (rc != -EBUSY || candidate >= guest_nofile_limit())
                break;
            candidate = fd_find(candidate + 1, 0);
        }
        if (rc == -EAGAIN && !used) {
            rc = wait_event_counter(fd, 0, 0);
            if (!rc)
                continue;
        }
        if (rc)
            return used ? (long)used : rc;
        if (e.length < 24 || e.length > sizeof e || e.length > left)
            return -EIO;
        int permission = !!(e.mask & HF_PERMS);
        if (permission)
            rc = fan_install_event(&e);
        if (!rc && copyout(dest + used, &e, e.length) < 0) {
            if (permission)
                close_fd(e.fd);
            rc = -EFAULT;
        }
        if (permission)
            fan_trace(group, e.fd, 0, rc);
        if (rc) {
            if (permission)
                (void)hub_fan(HF_ANSWER, group, 2, e.fd, NULL, NULL, NULL, NULL);
            return used ? (long)used : rc;
        }
        used += e.length;
    }
    return used;
}
static void fan_change(const struct file *file, unsigned mask) {
    if ((fl_fanotify_mask() & mask) && file && file->path && storage_tree(file->path) &&
        !shm_pool(file->path))
        hub_fan(HF_EVENT, 0, 0, mask | (file->mode >> 12 == 4 ? I_ISDIR : 0),
                file->path, NULL, NULL, NULL);
}
static void fan_close(int fd) {
    if (poll_alias(fd) < 0)
        hub_fan(HF_CLOSE, handles[fd].kind, 0, 0, NULL, NULL, NULL, NULL);
}
// Resolve only this group's active directory id. Revalidate both the guest
// mount and canonical path, then use ordinary directory open permission checks.
static long file_dispatch(long, uint64_t *, char [512]);
static long fan_open_handle(uint64_t *x) {
    unsigned uid, gid;
    if (!(guest_access_ids(1, &uid, &gid) & 4))
        return -EPERM;
    const struct file *mount = by_fd(x[0]);
    if (!mount)
        return -EBADF;
    struct { uint32_t bytes, format, id[2]; } handle;
    if (__arch_copy_from_user(&handle, (void *)x[1], 8))
        return -EFAULT;
    if (!handle.bytes || handle.bytes > 128)
        return -EINVAL;
    if (handle.bytes != 8 || handle.format != 0x464c)
        return -ESTALE;
    if (__arch_copy_from_user(handle.id, (void *)(x[1] + 8), sizeof handle.id))
        return -EFAULT;
    if (!storage_tree(mount->path) || shm_pool(mount->path))
        return -ESTALE;
    unsigned flags = guest_open_flags(x[2]);
    if (flags & ~(0x200000u | 0x80000u | 0x30000u | 0x8000u | 0x800u))
        return -EOPNOTSUPP;
    struct hub_fan_record e;
    int rc = hub_fan(HF_HANDLE, 0, handle.id[1], handle.id[0], NULL, NULL, &e, NULL);
    if (rc)
        return rc;
    char path[512];
    memcpy(path, e.name, sizeof path);
    if (resolve_at(-100, path) || expand_links(path, 1) || strcmp(path, e.name))
        return -ESTALE;
    // This is handle resolution, not a path open syscall. Do not enqueue
    // another FAN_OPEN for the DFID the monitor is currently resolving.
    char resolved[512] = {0};
    return file_dispatch(FL_openat, (uint64_t[6]){-100, (uintptr_t)path, flags | 0x10000}, resolved);
}
