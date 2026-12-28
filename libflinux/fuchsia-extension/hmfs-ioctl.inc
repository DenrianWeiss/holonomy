// SPDX-License-Identifier: GPL-2.0-only
// OH storage_daemon/utils/set_flag_utils.cpp encodes BOTH requests as _IOR.
// A virtual /data inode implements delete diagnostics. Native descriptors
// have already gone through liblinux's driver ioctl path.
#define FL_HMFS_GET_FLAGS   0x8004f546u
#define FL_HMFS_SET_FLAGS   0x8004f547u
#define FL_F2FS_GET_FEATURES 0x8004f50cu
#define FL_HMFS_MONITOR     0x2u

static long hmfs_ioctl(const struct file *file, unsigned cmd, uintptr_t arg) {
    int i = param_index(file);
    unsigned kind = file->mode >> 12;
    if (i < 0 || storage_tree(file->path) != 1 || (kind != 4 && kind != 8))
        return -ENOTTY;
    if (cmd == FL_F2FS_GET_FEATURES || cmd == FL_HMFS_GET_FLAGS) {
        // The workspace isn't an F2FS superblock. In particular SQLite must
        // not enable F2FS_FEATURE_ATOMIC_WRITE on our ordinary VMO writes.
        uint32_t flags = cmd == FL_F2FS_GET_FEATURES ? 0 : params[i].hmfs_flags;
        return __arch_copy_to_user((void *)arg, &flags, sizeof flags) ? -EFAULT : 0;
    }
    if (cmd != FL_HMFS_SET_FLAGS)
        return -ENOTTY;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (uid != params[i].uid && !guest_fowner_capable())
        return -EPERM;
    uint32_t flags;
    if (__arch_copy_from_user(&flags, (void *)arg, sizeof flags))
        return -EFAULT;
    if (flags & ~FL_HMFS_MONITOR)
        return -EOPNOTSUPP;
    uint32_t previous = params[i].hmfs_flags;
    if (flags == previous)
        return 0;
    params[i].hmfs_flags = flags;
    int rc = workspace_store(file);
    if (rc) {
        params[i].hmfs_flags = previous;
        return rc;
    }
    if (kind == 4)
        publish_dir(file);
    return 0;
}

// Emit a privacy-preserving DFX record only after the mutation committed.
// A rename preserves the source inode, but can remove the destination inode.
static void hmfs_deleted(const struct file *file, int replaced) {
    int i = param_index(file);
    if (i < 0 || !(params[i].hmfs_flags & FL_HMFS_MONITOR))
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[112];
    int n = snprintf(line, sizeof line, "FL_HMFS_DELETE pid=%u uid=%u kind=%u replaced=%d\n",
                     pid, uid, (unsigned)file->mode >> 12, replaced);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, (size_t)n);
}
