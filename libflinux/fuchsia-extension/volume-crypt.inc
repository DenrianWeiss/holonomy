// SPDX-License-Identifier: GPL-2.0-only
// A fresh ram1 superblock is the only keyring reachable through this RPC.
// All work runs on the liblinux mount thread. No guest fd or key serial
// is interpreted in the supervisor's process.
#include "fscrypt-wire.h"
static struct {
    int (*set_policy)(void *, const void *);
    int (*add)(void *, void *);
    int (*remove)(void *, void *);
    int (*remove_all)(void *, void *);
    int (*status)(void *, void *);
} crypt_ops;

static int bind_crypt_ops(void *kernel) {
    crypt_ops.set_policy = dlsym(kernel, "fscrypt_ioctl_set_policy");
    crypt_ops.add = dlsym(kernel, "fscrypt_ioctl_add_key");
    crypt_ops.remove = dlsym(kernel, "fscrypt_ioctl_remove_key");
    crypt_ops.remove_all = dlsym(kernel, "fscrypt_ioctl_remove_key_all_users");
    crypt_ops.status = dlsym(kernel, "fscrypt_ioctl_get_key_status");
    return crypt_ops.set_policy && crypt_ops.add && crypt_ops.remove && crypt_ops.remove_all && crypt_ops.status ? 0 : -ENOSYS;
}

static int volume_crypt(uint64_t cmd, uint64_t off, void *buf, size_t len) {
    if (cmd > UINT32_MAX || !fl_crypt_command(cmd) || off || !buf ||
        len != sizeof(struct fl_crypt_packet))
        return -EINVAL;
    if (!private_mounted)
        return -EOPNOTSUPP;
    if (cmd == FL_CRYPT_READY)
        return 0;
    struct fl_crypt_packet arg;
    memcpy(&arg, buf, sizeof arg);
    fl_crypt_clear(buf, len);
    int rc = -EINVAL;
    if (cmd == FL_FSCRYPT_ADD) {
        struct fl_crypt_add header;
        memcpy(&header, arg.bytes, sizeof header);
        if (header.key_id || header.raw_size < 16 || header.raw_size > 64) {
            if (header.key_id && !header.raw_size)
                rc = -ENOKEY;
            goto out;
        }
    }
    struct kernel_path root;
    rc = fs.kern_path("/fl-private", 1, &root);
    if (rc)
        goto out;
    void *control = fs.file_open_root(&root, ".", 0100000, 0);
    fs.path_put(&root);
    rc = file_error(control);
    if (rc)
        goto out;
    // The hub verifies the service lease, and the runner checks guest
    // CAP_SYS_ADMIN for v1 mutations and all-users removal.
    rc = fl_caps_enter(supervisor_sid, mount_caps);
    if (!rc) {
        switch (cmd) {
        case FL_FSCRYPT_ADD: rc = crypt_ops.add(control, arg.bytes); break;
        case FL_FSCRYPT_REMOVE: rc = crypt_ops.remove(control, arg.bytes); break;
        case FL_FSCRYPT_REMOVE_ALL: rc = crypt_ops.remove_all(control, arg.bytes); break;
        case FL_FSCRYPT_STATUS: rc = crypt_ops.status(control, arg.bytes); break;
        default: rc = -EINVAL;
        }
        fl_caps_leave();
    }
    fs.__fput_sync(control);
    if (!rc)
        memcpy(buf, arg.bytes, fl_crypt_response_size(cmd));
out:
    fl_crypt_clear(&arg, sizeof arg);
    return rc;
}
