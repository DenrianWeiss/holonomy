// SPDX-License-Identifier: GPL-2.0-only
// Common DAC checks for the ksys_access PAL, faccessat and faccessat2.
// Linux fs/namei.c generic_permission() applies exactly one mode class,
// then tests CAP_DAC_READ_SEARCH and CAP_DAC_OVERRIDE.
uint64_t guest_access_ids(int effective, unsigned *uid, unsigned *gid);
// As in Linux build_open_flags(), O_TRUNC implies write permission
// even with O_RDONLY. Character devices themselves are never truncated.
static inline unsigned device_open_want(unsigned flags) {
    unsigned mode = flags & 3;
    return (mode == 0 ? 4u : mode == 1 ? 2u : 6u) | (flags & 0x200 ? 2u : 0u);
}

static int access_mode_as(const struct file *file, unsigned want, int flags,
                          unsigned owner, unsigned group) {
    if (!want || (file->mode >> 12) == 10)
        return 0;
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(flags & 0x200, &uid, &gid);
    unsigned mode = file->mode;
    int dir = (mode >> 12) == 4;
    if ((caps & (1UL << 2)) && (dir ? !(want & 2) : want == 4))
        return 0;
    if ((caps & (1UL << 1)) && (dir || !(want & 1)))
        return 0;
#ifdef VFS_ACL_VAL_MAX
    // The group bits in st_mode are ACL_MASK and may not grant the
    // requested access to the owning group. Evaluate named entries even
    // when OTHER would otherwise allow access.
    if (dir || (mode >> 12) == 8) {
        unsigned char bytes[VFS_ACL_VAL_MAX];
        long len = vfs_acl_read(file, 0, bytes, &mode, &owner, &group);
        if ((caps & (1UL << 1)) && (mode & 0111))
            return 0;
        if (len >= 0)
            return fl_acl_allows(bytes, len, want, owner, group, uid, gid,
                                 guest_supplementary_group) ? 0 : -EACCES;
        if (len != -ENODATA)
            return (int)len;
    }
#endif
    if ((caps & (1UL << 1)) && (mode & 0111))
        return 0;
    unsigned bits = mode;
    if (owner == uid)
        bits >>= 6;
    else if (group == gid || guest_supplementary_group(group))
        bits >>= 3;
    if ((bits & want) == want)
        return 0;
    return -13;
}

static int access_mode(const struct file *file, unsigned want, int flags) {
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    struct file dev;
    uint64_t ids;
    if (boot_static_view(file, &dev, &ids))
        return access_mode_as(&dev, want, flags, (unsigned)ids, ids >> 32);
#endif
    int index = param_index(file);
    if (index >= 0)
        return access_mode_as(file, want, flags, params[index].uid, params[index].gid);
    struct bundle_view *view = bundle_view(file);
    uint64_t owner = view ? view->ownership : 0;
    return access_mode_as(file, want, flags, (unsigned)owner, owner >> 32);
}

static int access_diagnostic(const struct file *target, const struct file *checked,
                             unsigned want, unsigned depth, int rc) {
#ifdef HUB_ACL_MAX
    if (rc && target->path && strstr(target->path, "/database/com.ohos.settingsdata/") &&
        !strcmp(guest_domain(), "u:r:distributeddata:s0")) {
        static unsigned counts[2];
        unsigned n = ++counts[depth != 0];
        if (!(n & (n - 1))) {
            int i = param_index(checked);
            unsigned uid = i >= 0 ? params[i].uid : 0, gid = i >= 0 ? params[i].gid : 0;
            unsigned mode = checked->mode;
            unsigned char bytes[VFS_ACL_VAL_MAX];
            long acl = vfs_acl_read(checked, 0, bytes, &mode, &uid, &gid);
            char msg[192];
            snprintf(msg, sizeof msg, "FL_DDMS_DAC depth=%u mode=%o owner=%u group=%u want=%u acl=%ld rc=%d n=%u\n",
                     depth, mode, uid, gid, want, acl, rc, n);
            zx_debug_write(msg, strlen(msg));
        }
    }
#else
    (void)target; (void)checked; (void)want; (void)depth;
#endif
    return rc;
}

static int access_node(const struct file *file, unsigned want, int flags) {
    if (!file)
        return -2;
    if (!(flags & 0x1000) && file->path && file->path[0] == '/') {
        // Some index and synthetic entries have no explicit parent inode.
        // Check search permission on every represented ancestor. Never
        // create missing workspace entries during a permission query.
        char name[512];
        size_t len = strlen(file->path);
        if (len >= sizeof name)
            return -36;
        memcpy(name, file->path, len + 1);
        unsigned depth = 0;
        for (char *p = name + 1; (p = strchr(p, '/')); ++p) {
            ++depth;
            *p = 0;
            int i = workspace_find(name, p - name);
            const struct file *dir = i >= 0 ? &params[i].file : lookup(name);
            *p = '/';
            if (!dir)
                continue;
            if ((dir->mode >> 12) != 4)
                return -20;
            int rc = access_mode(dir, 1, flags);
            if (rc)
                return access_diagnostic(file, dir, 1, depth, rc);
        }
    }
    int rc = access_mode(file, want, flags);
    if (rc)
        return access_diagnostic(file, file, want, 0, rc);
    unsigned type = file->mode >> 12;
    if ((want & 2) && (type == 4 || type == 8 || type == 10) &&
        !mutable_node(file) && !backing(file) && file != &current_context)
        return -30;
    return 0;
}

static int access_empty(int fd, unsigned mode, int flags) {
    if (!(flags & 0x1000))
        return -2;
    if (fd != -100) {
        const struct file *file = by_fd(fd);
        return file ? access_node(file, mode, flags) : -9;
    }
    char name[512] = ".";
    int rc = resolve_at(-100, name);
    if (!rc)
        rc = expand_links(name, 1);
    if (rc)
        return rc;
    const struct file *file = lookup(name);
    if (!file)
        file = workspace(name, 0);
    if (!file && !strcmp(name, "/")) {
        static const struct file root = {"/", NULL, 0, 0040555};
        file = &root;
    }
    return access_node(file, mode, flags);
}
