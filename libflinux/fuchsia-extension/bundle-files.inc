// SPDX-License-Identifier: GPL-2.0-only
// A lookup pins a restricted VMO until the last duplicate closes. Never
// cache a path across opens: the installer may replace or revoke it.
static long copyout(long, const void *, size_t);
static struct bundle_view *bundle_view(const struct file *file) {
    uintptr_t offset = (uintptr_t)file - (uintptr_t)bundle_views;
    if (offset >= sizeof fd_index->views || offset % sizeof bundle_views[0])
        return NULL;
    struct bundle_view *view = &bundle_views[offset / sizeof bundle_views[0]];
    return view->vmo ? view : NULL;
}

static void bundle_sample(unsigned op, int rc) {
    static const char *const names[] = {"publish", "open", "remove", "list", "mode"};
    static unsigned counts[5][128];
    unsigned error = rc < 0 && rc > -128 ? (unsigned)-rc : 0;
    unsigned n = ++counts[op][error];
    if (!n || (n & (n - 1)))
        return;
    char msg[80];
    snprintf(msg, sizeof msg, "FL_BUNDLE op=%s rc=%d samples=%u\n", names[op], rc, n);
    zx_debug_write(msg, strlen(msg));
}

static void publish_bundle_change(const struct file *file, int removed, int attrs) {
#ifndef FL_CORE_IMAGES
    (void)attrs;
#endif
    int i = param_index(file);
    if (i >= 0 && !strcmp(file->path, HUB_NATIVE_FILE) && initial_task()) {
        int rc = hub_native_file_publish(removed ? 0 : params[i].vmo, file->size, file->mode,
                                         params[i].uid, params[i].gid);
        static unsigned samples[2];
        unsigned n = ++samples[!!rc];
        if (!(n & (n - 1))) {
            char line[120];
            snprintf(line, sizeof line, "FL_NATIVE_PUBLISH rc=%d group=%d readable=%d samples=%u\n",
                     rc, params[i].gid == 3020, !!(file->mode & 0040), n);
            zx_debug_write(line, strlen(line));
        }
        return;
    }
    if (i < 0 || params[i].private_file || (file->mode >> 12) != 8 || !hub_bundle_path(file->path) ||
        !exe_path || strcmp(exe_path, "/system/bin/sa_main") ||
        strcmp(guest_domain(), "u:r:installs:s0"))
        return;
    // Open descriptors outlive unlink and rename-over. Only the current
    // directory entry may publish or withdraw a name on close.
    if (workspace_find(file->path, strlen(file->path)) != i)
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (uid != 3060)
        return;
    if (!(file->mode & 4))
        removed = 1;
#ifdef FL_CORE_IMAGES
    // A mode-only RPC checks the size of the previously frozen snapshot.
    // A writer may have extended/truncated the same VMO since publication.
    // Let close publish the final contents and mode after the last write.
    // Revocation must still take effect immediately.
    if (attrs && !removed && (!params[i].published || params[i].publication_resized)) {
        FOR_OPEN_FD(int, fd, 0)
            if (handles[fd].file == file && (handles[description(fd)].flags & 3))
                return;
    }
#endif
    // Publication and mode RPCs serialize on hub/volume locks. Duplicate the
    // VMO handle and snapshot label/size/mode so the RPC runs without holding
    // the guest gate, then commit local published state only if the inode and
    // VMO generation are still unchanged on return.
    char pub_path[512], pub_label[sizeof params[i].label];
    snprintf(pub_path, sizeof pub_path, "%s", file->path);
    snprintf(pub_label, sizeof pub_label, "%s", params[i].label);
    uint64_t size = file->size;
    unsigned mode = file->mode;
    zx_handle_t vhold = 0, v = params[i].vmo;
    if (!v || zx_handle_duplicate(v, ZX_RIGHT_SAME_RIGHTS, &vhold))
        return;
    zx_info_handle_basic_t info = {0};
    zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL);

#ifdef FL_CORE_IMAGES
    int set_mode = attrs && !removed && params[i].published && !params[i].publication_resized;
#else
    (void)attrs;
    int set_mode = 0;
#endif
    unlock_guest();
    int status;
#ifdef FL_CORE_IMAGES
    if (set_mode)
        status = hub_bundle_set_mode(pub_path, vhold, size, mode, pub_label);
    else
#endif
        status = hub_bundle_publish_labeled(pub_path, removed ? 0 : vhold, size, mode, pub_label);
    zx_handle_close(vhold);
    lock_guest();

    zx_info_handle_basic_t now_info = {0};
    int same = param_index(file) == i && params[i].vmo &&
               workspace_find(pub_path, strlen(pub_path)) == i &&
               !zx_object_get_info(params[i].vmo, ZX_INFO_HANDLE_BASIC, &now_info, sizeof now_info, NULL, NULL) &&
               now_info.koid == info.koid;
    if (same && !set_mode && !status) {
        params[i].published = !removed;
        params[i].publication_resized = !removed && file->size != size;
    }
    bundle_sample(set_mode ? 4 : removed ? 2 : 0, status);
}

static void publish_bundle(const struct file *file, int removed) {
    publish_bundle_change(file, removed, 0);
}

// The installer can inspect its previous public names without acquiring
// the foundation reader's VMO. No file object is cached across RPCs.
static int installer_public_name(const char *path) {
    return exe_path && hub_bundle_path(path) && installer_label_subject();
}

// The registry supplies no native inode number. Use the same synthetic
// identity for stat and readdir, never as an authorization token.
static uint64_t installer_name_ino(const char *path) {
    uint64_t hash = UINT64_C(14695981039346656037);
    for (; *path; ++path)
        hash = (hash ^ (unsigned char)*path) * UINT64_C(1099511628211);
    return hash | (UINT64_C(1) << 62);
}

static void close_bundle(const struct file *file, int fd) {
    struct bundle_view *view = bundle_view(file);
    if (!view) {
        if (handles[description(fd)].flags & 3)
            publish_bundle(file, 0);
        return;
    }
    // dup2 can move a bundle view into stdin/stdout/stderr.
    FOR_OPEN_FD(int, i, 0)
        if (i != fd && handles[i].file == file)
            return;
    zx_handle_close(view->vmo);
    *view = (struct bundle_view){0};
}

static long open_bundle(const char *path, long nr, uint64_t *x) {
    int native = !strcmp(path, HUB_NATIVE_FILE);
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (native) {
        if (uid != 3020 || guest_real_uid() != 3020 ||
            strcmp(guest_domain(), "u:r:accesstoken_service:s0"))
            return -2;
    } else if (uid != 5523 || !hub_bundle_path(path) || strcmp(guest_domain(), "u:r:foundation:s0"))
        return -2;
    uint64_t ownership = native ? (uint64_t)3020 << 32 : 3060;
    uint64_t size;
    unsigned mode;
    zx_handle_t vmo = 0;
    uint64_t inode;
    long rc = -EIO;
    if (native) {
        vmo = hub_native_file_open(&size, &mode);
        if (!vmo)
            return -ENOENT;
        zx_info_handle_basic_t info;
        if (zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
            goto done;
        inode = info.koid;
    } else {
        // Only successful readable openat needs a restricted VMO. In
        // particular O_DIRECTORY probes of regular files only need type.
        unsigned flags = x[2];
        int data = nr == FL_openat && (flags & 192) != 192 && !(flags & (0x10000 | 3 | 512));
        char opath[512];
        if (strlen(path) >= sizeof opath)
            return -ENAMETOOLONG;
        strcpy(opath, path);
        // Synchronous bundle lookup RPC outside the guest gate.
        unlock_guest();
        rc = hub_bundle_lookup(opath, &size, &mode, &inode, data ? &vmo : NULL);
        lock_guest();
        unsigned pid1, uid1, gid1;
        guest_ids(&pid1, &uid1, &gid1);
        if (pid1 != pid || uid1 != uid || gid1 != gid) {
            rc = -EAGAIN;
            goto done;
        }
        if (rc)
            goto done;
    }
    if (nr == FL_newfstatat) {
        uint64_t st[16] = {1, inode, mode | (1UL << 32), ownership, 0, 0, size,
                           4096, (size + 511) / 512};
        rc = copyout(x[2], st, sizeof st) < 0 ? -14 : 0;
    } else if (nr == FL_readlinkat) {
        rc = -22;
    } else if (nr == FL_faccessat) {
        rc = (x[2] & ~7UL) ? -22 : (x[2] & 2) ? -30 : (x[2] & 1) && !(mode & 1) ? -13 : 0;
    } else if (nr == FL_openat) {
        unsigned flags = x[2];
        if ((flags & 192) == 192)
            rc = -17;
        else if (flags & 0x10000)
            rc = -20;
        else if (flags & (3 | 512))
            rc = -30;
        else {
            int fd = 3, slot = 0;
            int limit = (int)guest_nofile_limit();
            fd = fd_find(fd, 0);
            while (slot < MAXFD && bundle_views[slot].vmo)
                ++slot;
            rc = -24;
            if (fd < limit && slot < MAXFD) {
                struct bundle_view *view = &bundle_views[slot];
                strcpy(view->name, path);
                view->node = (struct file){view->name, NULL, size, mode};
                view->inode = inode;
                view->ownership = ownership;
                view->vmo = vmo;
                vmo = 0;
                fd_set_file(fd, &view->node);
                handles[fd].cloexec = flags & 0x80000;
                handles[fd].flags = flags & (0x400 | 0x800);
                handles[fd].pos = 0;
                rc = fd;
            }
        }
    } else {
        rc = -38;
    }
done:
    if (vmo)
        zx_handle_close(vmo);
    if (!native)
        bundle_sample(1, rc < 0 ? rc : 0);
    return rc;
}
