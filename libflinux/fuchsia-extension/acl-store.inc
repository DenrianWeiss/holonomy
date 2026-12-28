// SPDX-License-Identifier: GPL-2.0-only
// Included before listxattr and access-dac. A published inode's authoritative
// ACL is in the hub. Only unregistered objects use process-local storage.
#include "posix-acl.h"
#define VFS_ACL_VAL_MAX 1024u
struct vfs_acl_slot {
    const struct file *node;
    unsigned is_default;
    unsigned char bytes[VFS_ACL_VAL_MAX];
    size_t length;
};
static struct vfs_acl_slot vfs_acl_slots[512];
static unsigned vfs_acl_limit;
static struct vfs_acl_slot *vfs_acl_local(const struct file *node, unsigned is_default) {
    for (unsigned i = 0; i < vfs_acl_limit; ++i)
        if (vfs_acl_slots[i].node == node && vfs_acl_slots[i].is_default == is_default)
            return vfs_acl_slots + i;
    return NULL;
}

static void vfs_acl_forget(const struct file *node) {
    for (unsigned i = 0; i < vfs_acl_limit; ++i)
        if (vfs_acl_slots[i].node == node)
            memset(vfs_acl_slots + i, 0, sizeof *vfs_acl_slots);
    while (vfs_acl_limit && !vfs_acl_slots[vfs_acl_limit-1].node)
        --vfs_acl_limit;
}

#ifdef HUB_ACL_MAX
_Static_assert(HUB_ACL_MAX == VFS_ACL_VAL_MAX, "hub and guest ACL limits differ");
static int vfs_acl_shared(const struct file *node, unsigned *vmo) {
    int i = param_index(node);
    if (i < 0 || !node->path || !storage_tree(node->path))
        return 0;
    if ((node->mode >> 12) == 4) {
        *vmo = 0;
        return 1;
    }
    if ((node->mode >> 12) != 8 || !params[i].registered)
        return 0;
    if (params[i].cold_koid) {
        int rc = ws_restore(i);
        if (rc)
            return rc;
    }
    *vmo = params[i].vmo;
    return *vmo ? 1 : -ESTALE;
}

static unsigned vfs_acl_create_mode(const char *path, unsigned requested, unsigned umask_bits) {
    unsigned fallback = requested & ~(umask_bits & 0777);
    if (!path || !storage_tree(path))
        return fallback;
    const char *end = strrchr(path, '/');
    char parent[512];
    if (!end || end == path || (size_t)(end-path) >= sizeof parent)
        return fallback;
    memcpy(parent, path, end-path);
    parent[end-path] = 0;
    unsigned char bytes[VFS_ACL_VAL_MAX];
    unsigned mode = 0;
    long len = hub_acl_get(parent, 0, 1, bytes, sizeof bytes, &mode, NULL, NULL);
    if (len < 0 || (size_t)len > sizeof bytes || fl_acl_validate(bytes, len))
        return fallback;
    return requested & (~0777u | fl_acl_mode(bytes, len));
}
#endif

static long vfs_acl_read(const struct file *node, unsigned is_default, unsigned char *bytes,
                         unsigned *mode, unsigned *uid, unsigned *gid) {
#ifdef HUB_ACL_MAX
    unsigned vmo = 0;
    int shared = vfs_acl_shared(node, &vmo);
    if (shared < 0)
        return shared;
    if (shared) {
        long n = hub_acl_get(node->path, vmo, is_default, bytes, VFS_ACL_VAL_MAX, mode, uid, gid);
        if (n >= 0 && (n > VFS_ACL_VAL_MAX || fl_acl_validate(bytes, n)))
            return -EIO;
        if (n != -ENOENT && n != -ENODEV)
            return n;
    }
#else
    (void)mode; (void)uid; (void)gid;
#endif
    struct vfs_acl_slot *slot = vfs_acl_local(node, is_default);
    if (!slot)
        return -ENODATA;
    memcpy(bytes, slot->bytes, slot->length);
    return slot->length;
}
