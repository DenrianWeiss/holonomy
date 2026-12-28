// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 include/uapi/linux/fscrypt.h, arm64. Bound raw[] before copying it into the
// private guest channel. Never resolve an external provisioning key serial.
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fscrypt-wire.h"

// Keep the superblock check ahead of uaccess (ext4/ioctl.c:1535-1553).
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
#define FL_CRYPT_BOUND 1
#endif
static long fscrypt_key_request(unsigned cmd, uintptr_t arg, int encrypted, uint64_t caps) {
    if (!fscrypt_key_command(cmd))
        return -ENOTTY;
    if (!encrypted)
        return -EOPNOTSUPP;
    int admin = !!(caps & (1ULL << 21));
    // fs/crypto/keyring.c:1094 checks this before do_remove_key().
    if (cmd == FL_FSCRYPT_REMOVE_ALL && !admin)
        return -EACCES;
    union {
        struct fl_crypt_add add;
        struct fl_crypt_remove remove;
        struct fl_crypt_status status;
    } u;
    size_t n = cmd == FL_FSCRYPT_ADD ? sizeof u.add :
               cmd == FL_FSCRYPT_STATUS ? sizeof u.status : sizeof u.remove;
    int rc = -EFAULT;
    if (arg > UINTPTR_MAX - n || __arch_copy_from_user(&u, (const void *)arg, n))
        goto clear;
    // All three layouts have a common initial key_spec. Ignore output
    // fields and the unused part of the selector just as Linux does.
    unsigned type = u.add.spec.type;
    rc = -EINVAL;
    if ((type != 1 && type != 2) || u.add.spec.reserved)
        goto clear;
    static const uint32_t zero[8];
    if ((cmd == FL_FSCRYPT_ADD && memcmp(u.add.reserved, zero, sizeof u.add.reserved)) ||
        (cmd == FL_FSCRYPT_STATUS && memcmp(u.status.reserved, zero, sizeof u.status.reserved)) ||
        ((cmd == FL_FSCRYPT_REMOVE || cmd == FL_FSCRYPT_REMOVE_ALL) &&
         memcmp(u.remove.reserved, zero, sizeof u.remove.reserved)))
        goto clear;
    if (type == 1 && cmd != FL_FSCRYPT_STATUS && !admin) {
        rc = -EACCES;
        goto clear;
    }
    if (cmd == FL_FSCRYPT_ADD) {
        if (u.add.key_id ? u.add.raw_size != 0 : (u.add.raw_size < 16 || u.add.raw_size > 64))
            goto clear;
#ifdef FL_CRYPT_BOUND
        if (u.add.key_id) {
            rc = -ENOKEY;
            goto clear;
        }
#else
        if (!u.add.key_id) {
            rc = -EACCES;
            goto clear;
        }
#endif
    }
#ifdef FL_CRYPT_BOUND
    struct fl_crypt_packet packet = {0};
    memcpy(packet.bytes, &u, n);
    if (cmd == FL_FSCRYPT_ADD && (arg + n > UINTPTR_MAX - u.add.raw_size ||
        __arch_copy_from_user(packet.bytes + n, (const void *)(arg + n), u.add.raw_size))) {
        rc = -EFAULT;
    } else {
        rc = hub_fscrypt(cmd, &packet);
        if (!rc) {
            // Linux writes only the output portions, preserving input and
            // avoiding any copy of the ADD tail back into the address space.
            size_t off = 0, len = 0;
            if (cmd == FL_FSCRYPT_ADD && type == 2) {
                off = offsetof(struct fl_crypt_spec, selector);
                len = 16;
            } else if (cmd == FL_FSCRYPT_STATUS) {
                off = offsetof(struct fl_crypt_status, status);
                len = n - off;
            } else if (cmd != FL_FSCRYPT_ADD) {
                off = offsetof(struct fl_crypt_remove, flags);
                len = sizeof(uint32_t);
            }
            if (len && __arch_copy_to_user((void *)(arg + off), packet.bytes + off, len))
                rc = -EFAULT;
        }
    }
    fl_crypt_clear(&packet, sizeof packet);
#else
    rc = -EOPNOTSUPP;
#endif
clear:
    for (size_t i = 0; i < sizeof u; ++i)
        ((volatile unsigned char *)&u)[i] = 0;
    return rc;
}

static long fscrypt_key_ioctl(const struct file *file, long fd, unsigned cmd, uintptr_t arg) {
    if (!file || by_fd(fd) != file)
        return -EBADF;
    unsigned kind = file->mode >> 12;
    if (!fscrypt_key_command(cmd) || (kind != 4 && kind != 8) ||
        !file->path || storage_tree(file->path) != 1)
        return -ENOTTY;
    if (!storage_label_subject() || guest_real_uid())
        return -EACCES;
    // Only the /data directory itself is the storage daemon control fd.
    // Other VMOs and public verity objects are not private volume handles.
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
#ifdef FL_CRYPT_BOUND
    if (kind == 4 && !strcmp(file->path, "/data")) {
        int rc = hub_fscrypt(FL_CRYPT_READY, NULL);
        if (rc)
            return rc;
        // OpenHarmony libfscrypt CheckKernelFscrypt negotiates v1 by
        // ENOTTY. Its v2 provider explicitly lacks GenerateAppkey and
        // DeleteAppkey. Those two workers use the FBEX/logon backend,
        // which cannot perform the v2 ioctls, even for a non-null input.
        if (binder_el5_appkey())
            return -ENOTTY;
        return fscrypt_key_request(cmd, arg, 1, caps);
    }
#endif
    return fscrypt_key_request(cmd, arg, 0, caps);
}
