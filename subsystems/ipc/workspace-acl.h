// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "../fuchsia-extension/posix-acl.h"
#include <stdlib.h>

// Sparse, registry-owned inode attributes. Never send these pointers over IPC.
struct ws_acl {
    size_t size;
    unsigned char bytes[];
};

static struct ws_acl *ws_acl_copy(const void *bytes, size_t size) {
    struct ws_acl *acl = malloc(sizeof *acl + size);
    if (acl) {
        acl->size = size;
        memcpy(acl->bytes, bytes, size);
    }
    return acl;
}

static int ws_acl_create(const struct ws_acl *parent, unsigned *mode, struct ws_acl **access,
                         struct ws_acl **defaults) {
    if (!parent)
        return 0;
    struct ws_acl *a = ws_acl_copy(parent->bytes, parent->size);
    if (!a)
        return -ENOMEM;
    if (defaults && !(*defaults = ws_acl_copy(parent->bytes, parent->size))) {
        free(a);
        return -ENOMEM;
    }
    fl_acl_inherit(a->bytes, a->size, *mode);
    *mode = (*mode & ~0777u) | fl_acl_mode(a->bytes, a->size);
    *access = a;
    return 0;
}

static void ws_acl_chmod(struct ws_acl *a, unsigned mode) {
    if (a)
        fl_acl_chmod(a->bytes, a->size, mode);
}

enum { ACL_READ, ACL_WRITE, ACL_REMOVE };
static int ws_acl_op(struct ws_acl **slot, unsigned *mode, unsigned owner, unsigned expected,
                     unsigned action, unsigned flags, int defaults, void *data, size_t size) {
    if (action == ACL_READ) {
        if (!*slot)
            return -ENODATA;
        memcpy(data, (*slot)->bytes, (*slot)->size);
        return (int)(*slot)->size;
    }
    if (owner != expected)
        return -ESTALE;
    if (action == ACL_REMOVE) {
        if (!*slot)
            return -ENODATA;
        free(*slot);
        *slot = NULL;
        return 0;
    }
    if (action != ACL_WRITE || flags > 2)
        return -EINVAL;
    if (defaults && (*mode >> 12) != 4)
        return -EOPNOTSUPP;
    int rc = fl_acl_validate(data, size);
    if (rc)
        return rc;
    if (*slot && flags == 1)
        return -EEXIST;
    if (!*slot && flags == 2)
        return -ENODATA;
    struct ws_acl *a = ws_acl_copy(data, size);
    if (!a)
        return -ENOMEM;
    if (!defaults)
        *mode = (*mode & ~0777u) | fl_acl_mode(data, size);
    free(*slot);
    *slot = a;
    return 0;
}
