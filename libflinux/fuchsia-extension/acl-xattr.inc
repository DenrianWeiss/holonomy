// SPDX-License-Identifier: GPL-2.0-only
static long vfs_acl_call(const struct file *node, const char *key, long nr, uint64_t *x) {
    if (!node)
        return -ENOENT;
    unsigned is_default = !strcmp(key, "system.posix_acl_default");
    int is_get = nr == FL_getxattr || nr == FL_lgetxattr || nr == FL_fgetxattr;
    int is_remove = vfs_xattr_remove_nr(nr);
    unsigned mode = node->mode;
    unsigned char val[VFS_ACL_VAL_MAX];
    if (is_get) {
        long size = vfs_acl_read(node, is_default, val, &mode, NULL, NULL);
        if (size < 0 || !x[3])
            return size;
        if (x[3] < (size_t)size)
            return -ERANGE;
        return copyout(x[2], val, size) < 0 ? -EFAULT : size;
    }
    int index = param_index(node);
    struct memfd_state *ms = vfs_memfd_state_for(node);
    if (index < 0 && !ms && !backing(node))
        return -EROFS;
    unsigned euid = 0, egid = 0;
    (void)guest_access_ids(1, &euid, &egid);
    unsigned owner_uid = 0;
    if (ms)
        owner_uid = ms->uid;
    else if (index >= 0)
        owner_uid = params[index].uid;
    else {
        struct bundle_view *view = bundle_view(node);
        if (view)
            owner_uid = (unsigned)view->ownership;
    }
    if (euid != owner_uid && !guest_fowner_capable())
        return -EPERM;
    if (!is_remove && is_default && (mode >> 12) != 4)
        return -EOPNOTSUPP;
    size_t length = is_remove ? 0 : x[3];
    unsigned flags = is_remove ? 0 : x[4];
    if (!is_remove) {
        if (x[4] > 2)
            return -EINVAL;
        if (length > sizeof val)
            return -E2BIG;
        if (length && __arch_copy_from_user(val, (void *)x[2], length))
            return -EFAULT;
        if (!length || (length == 4 && fl_acl_u32(val) == 2)) {
            length = 0;
            is_remove = 1;
        } else {
            int rc = fl_acl_validate(val, length);
            if (rc)
                return rc;
        }
    }
    int local = 1;
#ifdef HUB_ACL_MAX
    unsigned vmo = 0;
    int shared = vfs_acl_shared(node, &vmo);
    if (shared < 0)
        return shared;
    if (shared) {
        int rc = hub_acl_set(node->path, vmo, is_default, is_remove ? NULL : val, length,
                             flags, owner_uid, &mode);
        if (rc && rc != -ENOENT && rc != -ENODEV)
            return rc;
        local = rc != 0;
    }
#endif
    if (local) {
        struct vfs_acl_slot *slot = vfs_acl_local(node, is_default);
        if (is_remove) {
            if (!slot)
                return -ENODATA;
            memset(slot, 0, sizeof *slot);
            return 0;
        }
        if (slot && flags == 1)
            return -EEXIST;
        if (!slot && flags == 2)
            return -ENODATA;
        if (!slot) {
            unsigned i = 0;
            while (i < vfs_acl_limit && vfs_acl_slots[i].node)
                ++i;
            if (i == sizeof vfs_acl_slots / sizeof *vfs_acl_slots)
                return -ENOSPC;
            if (i == vfs_acl_limit)
                ++vfs_acl_limit;
            slot = vfs_acl_slots + i;
            slot->node = node;
            slot->is_default = is_default;
        }
        memcpy(slot->bytes, val, length);
        slot->length = length;
        if (!is_default)
            mode = (mode & ~0777u) | fl_acl_mode(val, length);
    }
    if (!is_default) {
        if (ms)
            atomic_store(&ms->mode, (atomic_load(&ms->mode) & ~0777u) | (mode & 0777u));
        ((struct file *)node)->mode = (node->mode & ~0777u) | (mode & 0777u);
    }
    return 0;
}
