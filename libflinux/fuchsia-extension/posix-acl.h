// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Linux include/uapi/linux/posix_acl_xattr.h. Both supported architectures
// are little endian. Parcel and xattr storage need not be naturally aligned.
enum {
    FL_ACL_USER_OBJ = 1, FL_ACL_USER = 2, FL_ACL_GROUP_OBJ = 4,
    FL_ACL_GROUP = 8, FL_ACL_MASK = 16, FL_ACL_OTHER = 32
};
static inline unsigned fl_acl_u16(const unsigned char *p) {
    uint16_t v;
    memcpy(&v, p, sizeof v);
    return v;
}
static inline uint32_t fl_acl_u32(const unsigned char *p) {
    uint32_t v;
    memcpy(&v, p, sizeof v);
    return v;
}

static inline int fl_acl_validate(const void *bytes, size_t size) {
    const unsigned char *p = bytes;
    if (!p || size < 4 || ((size - 4) & 7))
        return -EINVAL;
    if (fl_acl_u32(p) != 2)
        return -EOPNOTSUPP;
    unsigned required = 0;
    unsigned last = 0;
    int named = 0;
    for (size_t i = 4; i < size; i += 8) {
        unsigned tag = fl_acl_u16(p+i);
        if (tag < last || fl_acl_u16(p+i+2) > 7)
            return -EINVAL;
        switch (tag) {
        case FL_ACL_USER:
        case FL_ACL_GROUP:
            // Multiple named users and groups are normal, unlike the four
            // singleton tags. Linux rejects the unmapped uid/gid sentinel.
            if (fl_acl_u32(p+i+4) == UINT32_MAX)
                return -EINVAL;
            named = 1;
            break;
        case FL_ACL_USER_OBJ:
        case FL_ACL_GROUP_OBJ:
        case FL_ACL_OTHER:
        case FL_ACL_MASK:
            if (last == tag)
                return -EINVAL;
            required |= tag;
            break;
        default:
            return -EINVAL;
        }
        last = tag;
    }
    if (named && !(required & FL_ACL_MASK))
        return -EINVAL;
    return (required & ~FL_ACL_MASK) == (FL_ACL_USER_OBJ | FL_ACL_GROUP_OBJ | FL_ACL_OTHER) ? 0 : -EINVAL;
}

// Only for ACLs already validated above. ACL_MASK, when present, replaces
// ACL_GROUP_OBJ as the group bits exposed by stat and controlled by chmod.
static inline unsigned fl_acl_mode(const void *bytes, size_t size) {
    const unsigned char *p = bytes;
    unsigned u = 0, g = 0, o = 0;
    for (size_t i = 4; i < size; i += 8) {
        unsigned perm = fl_acl_u16(p+i+2);
        switch (fl_acl_u16(p+i)) {
        case FL_ACL_USER_OBJ: u = perm; break;
        case FL_ACL_GROUP_OBJ:
        case FL_ACL_MASK: g = perm; break;
        case FL_ACL_OTHER: o = perm; break;
        }
    }
    return (u << 6) | (g << 3) | o;
}

static inline void fl_acl_chmod(void *bytes, size_t size, unsigned mode) {
    unsigned char *p = bytes;
    size_t group = 0;
    for (size_t i = 4; i < size; i += 8) {
        switch (fl_acl_u16(p+i)) {
        case FL_ACL_USER_OBJ: p[i+2] = (mode >> 6) & 7; break;
        case FL_ACL_GROUP_OBJ:
        case FL_ACL_MASK: group = i+2; break;
        case FL_ACL_OTHER: p[i+2] = mode & 7; break;
        }
    }
    if (group)
        p[group] = (mode >> 3) & 7;
}

static inline void fl_acl_inherit(void *bytes, size_t size, unsigned mode) {
    fl_acl_chmod(bytes, size, fl_acl_mode(bytes, size) & mode);
}

// Linux fs/posix_acl.c posix_acl_permission. An exact uid match excludes
// all group and other entries. A group match excludes OTHER even if denied.
// Multiple matching group entries must not combine partial permissions.
static inline int fl_acl_allows(const void *bytes, size_t size, unsigned want,
                                unsigned owner, unsigned group, unsigned uid, unsigned gid,
                                int (*supplementary)(unsigned)) {
    const unsigned char *p = bytes;
    unsigned mask = 7, matched = 0, allowed = 0;
    for (size_t i = 4; i < size; i += 8) {
        unsigned perm = fl_acl_u16(p+i+2), tag = fl_acl_u16(p+i);
        unsigned id = fl_acl_u32(p+i+4);
        switch (tag) {
        case FL_ACL_USER_OBJ:
            if (owner == uid)
                return (perm & want) == want;
            break;
        case FL_ACL_USER:
            if (id == uid)
                return (perm & (fl_acl_mode(bytes, size) >> 3) & want) == want;
            break;
        case FL_ACL_GROUP_OBJ:
        case FL_ACL_GROUP:
            if (tag == FL_ACL_GROUP_OBJ)
                id = group;
            if (id == gid || supplementary(id)) {
                matched = 1;
                allowed |= (perm & want) == want;
            }
            break;
        case FL_ACL_MASK: mask = perm; break;
        case FL_ACL_OTHER:
            return matched ? allowed && (mask & want) == want : (perm & want) == want;
        }
    }
    return 0;
}
