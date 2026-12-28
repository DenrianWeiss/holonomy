// SPDX-License-Identifier: GPL-2.0-only
// The trusted storage daemon owns the guest's device mounts, shared like
// FunctionFS across supervisors. Sandbox bind mounts retain their own view.
static int hm_target(const char *dst, unsigned *user, unsigned *kind) {
    const char *suffix = hm_path(dst, user, kind);
    if (!suffix)
        return 0;
    if (*kind == HM_CLOUD && !strcmp(suffix, "/files/Docs")) {
        *kind = HM_DOCS;
        return 1;
    }
    return !*suffix;
}
static int hm_authorize(void) {
    if (!tasks)
        return -ENODEV;
    if (!guest_mount_capable() || *fs_view->root || !storage_label_subject())
        return -EPERM;
    return 0;
}
static int hm_commit(unsigned user, unsigned kind, int mount, unsigned options) {
    int rc = hm_transition(&tasks->hm, user, kind, mount, options);
    char buf[120];
    int n = snprintf(buf, sizeof buf, "FL_HM_MOUNT user=%u kind=%u mount=%d rc=%d\n",
                     user, kind, mount, rc);
    if (n > 0 && (size_t)n < sizeof buf)
        zx_debug_write(buf, (size_t)n);
    return rc;
}
// A real distributed backend takes responsibility for mount, resolution
// and teardown as a unit, including cloud_disk and the remote control plane.
#ifdef FL_BOARD_HMDFS
extern int fl_board_hm_mount(const char *, const char *, const char *, unsigned long, const char *);
extern int fl_board_hm_umount(const char *, unsigned long);
#endif
static int hm_mount(const char *type, const char *dst, const uint64_t *x) {
    int rc = hm_authorize();
    if (rc)
        return rc;
    char source[512], data[512];
    if ((rc = pathname(source, x[0])) || (rc = getpath(data, x[4])))
        return rc;
#ifdef FL_BOARD_HMDFS
    return fl_board_hm_mount(type, source, dst, x[3], data);
#else
    unsigned user, kind, options;
    if (!hm_target(dst, &user, &kind) || kind > HM_SHARE ||
        (kind == HM_SHARE) != !strcmp(type, "sharefs") || x[3] != 4)
        return -EOPNOTSUPP;
    char expected[128];
    snprintf(expected, sizeof expected, hm_pairs[kind].source, user);
    if (strcmp(source, expected))
        return -EINVAL;
    if ((rc = hm_options(data, user, kind, dst, &options)))
        return rc;
    if (!mount_source(source, 1) || !mount_source(dst, 1))
        return -ENOENT;
    if (atomic_load(&tasks->hm.active[user]) & (1u << kind))
        return -EBUSY;
    if (kind != HM_SHARE) {
        // The directory index exposes view names even to readdir. File
        // contents are always resolved into the original EL2 lower tree.
        // AppSpawn can predate storage_daemon. Publish every component it
        // looks up before making this mount visible to other supervisors.
        // Keep the index across detach/retry, like the lower directories.
        static const char *const dirs[] = {
            "", "/device_view", "/device_view/local", "/merge_view", "/cloud_merge_view"
        };
        for (unsigned i = 0; i < sizeof dirs / sizeof *dirs; ++i) {
            char index[128];
            snprintf(index, sizeof index, "/mnt/data/%u/hmdfs/.%s%s", user,
                     kind == HM_ACCOUNT ? "account" : "non_account", dirs[i]);
            if ((rc = sb_ws_ensure_dir(index)))
                return rc;
            struct hub_dir meta;
            rc = hub_directory_read(index, &meta);
            if (rc == -ENOENT)
                rc = publish_dir(mount_source(index, 0));
            if (rc)
                return rc;
        }
    }
    return hm_commit(user, kind, 1, options);
#endif
}
static int hm_bind(const char *source, const char *dst, unsigned long flags) {
    unsigned user, kind;
    if (flags != 4096 || !hm_target(dst, &user, &kind) || kind < HM_MEDIA || hm_authorize())
        return -ENOSYS;
    char expected[128];
    snprintf(expected, sizeof expected, hm_pairs[kind].source, user);
    if (strcmp(expected, source))
        return -ENOSYS;
    char key[512];
    strcpy(key, dst);
    int rc = hm_resolve(key);
    if (rc)
        return rc;
    if (!mount_source(key, 1))
        return -ENOENT;
    return hm_commit(user, kind, 1, 0);
}
static int hm_umount(const char *dst, unsigned long flags) {
    if (!tasks || !storage_label_subject())
        return -ENOSYS;
#ifdef FL_BOARD_HMDFS
    return hm_authorize() ? -EPERM : fl_board_hm_umount(dst, flags);
#else
    unsigned user, kind;
    if (!hm_target(dst, &user, &kind) || !(atomic_load(&tasks->hm.active[user]) & (1u << kind)))
        return -ENOSYS;
    if (hm_authorize())
        return -EPERM;
    if (flags & ~11UL)
        return -EINVAL;
    if (!(flags & 2)) {
        char key[512];
        strcpy(key, dst);
        int rc = hm_resolve(key);
        if (rc)
            return rc;
        // View roots resolve to the index, while files opened through
        // merge_view or device_view/local retain their EL2 backing names.
        char lower[128] = "";
        if (kind == HM_ACCOUNT || kind == HM_NON || kind == HM_MEDIA)
            snprintf(lower, sizeof lower, hm_pairs[kind == HM_MEDIA ? HM_ACCOUNT : kind].source, user);
        FOR_OPEN_FD(int, fd, 0)
            if (handles[fd].file && (below(handles[fd].file->path, key) ||
                                     (*lower && below(handles[fd].file->path, lower))))
                return -EBUSY;
    }
    return hm_commit(user, kind, 0, (unsigned)flags);
#endif
}
