// SPDX-License-Identifier: GPL-2.0-only
// VOL_AL00 Linux 6.6 fs/utimes.c and fs/attr.c. Resolution, checks and
// timestamp replacement are serialized by the guest filesystem gate.
static long workspace_utimens(int fd, uintptr_t name, uintptr_t input, unsigned flags,
                              char path[512]) {
    enum { now = 0x3fffffff, omit = 0x3ffffffe, nofollow = 0x100, empty = 0x1000 };
    struct fl_timespec times[2] = {{0, now}, {0, now}};
    if (input && __arch_copy_from_user(times, (const void *)input, sizeof times))
        return -EFAULT;
    // sys_utimensat skips even the flags and name checks for two OMITs.
    if (times[0].nsec == omit && times[1].nsec == omit)
        return 0;
    const struct file *file;
    int direct = !name && fd != -100;
    int trailing = 0;
    if (direct) {
        if (flags)
            return -EINVAL;
        if (guest_path_fd(fd))
            return -EBADF;
    } else {
        if (flags & ~(nofollow | empty))
            return -EINVAL;
        if (!name)
            return -EFAULT;
        int rc = pathname_suffix(path, name, &trailing);
        if (rc)
            return rc;
        if (!path[0]) {
            if (!(flags & empty))
                return -ENOENT;
            if (fd == -100)
                strcpy(path, fs_view->cwd);
            else
                direct = 1;
        } else {
            int follow = trailing || !(flags & nofollow);
            if (*fs_view->root)
                rc = rooted_path(fd, path, follow);
            else if (!(rc = resolve_at(fd, path)))
                rc = expand_links(path, follow);
            if (rc)
                return rc;
        }
    }
    if (direct) {
        file = by_fd(fd);
        if (!file)
            return -EBADF;
    } else {
        file = !trailing && (flags & nofollow) ? lookup_link(path) : lookup(path);
        if (!file) {
            int i = workspace_find(path, strlen(path));
            if (i >= 0)
                file = &params[i].file;
        }
        if (!file)
            return -ENOENT;
        if (trailing && file->mode >> 12 != 4)
            return -ENOTDIR;
        int rc = access_node(file, 0, 0x200);
        if (rc)
            return rc;
    }
    for (unsigned i = 0; i < 2; ++i)
        if ((uint64_t)times[i].nsec >= 1000000000 && times[i].nsec != now && times[i].nsec != omit)
            return -EINVAL;
    int index = param_index(file);
    unsigned type = file->mode >> 12;
    // Some /proc/.../attr entries have a VMO solely to stage a context
    // transition. They are not ordinary writable filesystem inodes.
    if (index < 0 || !mutable_node(file) || params[index].shared ||
        !strncmp(params[index].path, "/proc/", 6) ||
        (type != 4 && type != 8 && type != 10))
        return -EROFS;
#ifdef FL_CORE_IMAGES
    if (params[index].pin.vmo || params[index].sealed)
        return -EROFS;
#endif
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    if (uid != params[index].uid && !(caps & (1ULL << 3))) { // CAP_FOWNER
        // Only ATTR_TOUCH (NULL or two NOWs) can use ordinary write access.
        if (times[0].nsec != now || times[1].nsec != now)
            return -EPERM;
        int rc = access_mode(file, 2, 0x200);
        if (rc)
            return rc;
    }
    int64_t real, mono;
    int rc = fl_realtime_sample(&real, &mono);
    if (rc)
        return rc;
    struct workspace_times *dst = &params[index].times;
    struct workspace_times before = *dst;
    dst->sec[2] = real / 1000000000;
    dst->nsec[2] = real % 1000000000;
    dst->mask |= 0x80; // STATX_CTIME
    for (unsigned i = 0; i < 2; ++i) {
        if (times[i].nsec == omit)
            continue;
        dst->sec[i] = times[i].nsec == now ? dst->sec[2] : times[i].sec;
        dst->nsec[i] = times[i].nsec == now ? dst->nsec[2] : (uint32_t)times[i].nsec;
        dst->mask |= 0x20u << i; // STATX_ATIME, STATX_MTIME
    }
    rc = workspace_store(file);
    if (rc) {
        *dst = before;
        return rc;
    }
    notify_change(file, times[0].nsec == omit ? I_MODIFY :
                        times[1].nsec == omit ? I_ACCESS : I_ATTRIB, 0);
    return 0;
}
