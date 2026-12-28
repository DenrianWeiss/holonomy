// SPDX-License-Identifier: GPL-2.0-only
// The volume thread is the sole writer of these private directories. Hold
// one path reference throughout comparison, replacement and verification.
static long replace_directory_label(struct kernel_path *object,
                                    const struct fl_directory_labels *labels, int undo) {
    const char *key = "security.selinux";
    const char *from = undo ? labels->target : labels->old;
    const char *to = undo ? labels->old : labels->target;
    size_t old = strnlen(from, FL_VOLUME_LABEL_MAX), next = strnlen(to, FL_VOLUME_LABEL_MAX);
    if (!old || !next || old == FL_VOLUME_LABEL_MAX || next == FL_VOLUME_LABEL_MAX)
        return -EINVAL;
    ++old;
    ++next;
    char actual[FL_VOLUME_LABEL_MAX];
    long n = fs.vfs_getxattr(identity_map, object->dentry, key, actual, sizeof actual);
    if (n < 0)
        return n;
    // A timed-out request may have failed before it modified the inode.
    if (undo && (size_t)n == next && !memcmp(actual, to, next))
        return 0;
    if ((size_t)n != old || memcmp(actual, from, old))
        return -ESTALE;
    if (!strcmp(from, to))
        return 0;
    int rc = fs.mnt_want_write(object->mount);
    if (rc)
        return rc;
    rc = fs.vfs_setxattr(identity_map, object->dentry, key, to, next, 2 /* XATTR_REPLACE */);
    if (!rc) {
        n = fs.vfs_getxattr(identity_map, object->dentry, key, actual, sizeof actual);
        if (n < 0 || (size_t)n != next || memcmp(actual, to, next)) {
            rc = n < 0 ? (int)n : -EIO;
            // An undo must never reinstall the rejected label.
            if (!undo) {
                int rollback = fs.vfs_setxattr(identity_map, object->dentry, key, from, old, 2);
                n = fs.vfs_getxattr(identity_map, object->dentry, key, actual, sizeof actual);
                if (rollback || n < 0 || (size_t)n != old || memcmp(actual, from, old))
                    rc = -EIO;
            }
        }
    }
    fs.mnt_drop_write(object->mount);
    return rc;
}

// Only the volume worker owns a native descriptor. Check the exact dentry
// already pinned by label_io. Never export a policy or a key identifier.
static long inspect_directory(struct kernel_path *object, const char *expected, size_t len) {
    if (!private_mounted || !fscrypt_read_policy)
        return -EOPNOTSUPP;
    char actual[FL_VOLUME_LABEL_MAX];
    long n = fs.vfs_getxattr(identity_map, object->dentry, "security.selinux", actual, sizeof actual);
    if (n < 0)
        return n;
    if ((size_t)n != len || memcmp(expected, actual, len))
        return -ESTALE;
    void *dir = fs.file_open_root(object, ".", 0100000, 0);
    long rc = file_error(dir);
    if (rc)
        return rc;
    // Linux fscrypt_get_policy_ex_arg contains a u64 length and the
    // 24-byte policy union. An existing policy requires a separate lease
    // comparison before the caller can treat it as an idempotent request.
    struct { uint64_t size; uint8_t policy[24]; } result = {.size = 24};
    rc = fscrypt_read_policy(dir, &result);
    fs.__fput_sync(dir);
    return rc == -ENODATA ? 0 : rc ? rc : -EEXIST;
}
