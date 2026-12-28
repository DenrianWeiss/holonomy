// SPDX-License-Identifier: GPL-2.0-only
// Pure inode metadata and security.selinux label storage shared by the hub
// server and host tests. Linux errno numbers are used explicitly so host and
// guest results agree. Callers serialize access to each store.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define NODE_LABEL_CAP 256u
#define SOCK_NODE_CAP 256u
#define CG_LABEL_CAP 512u

// Canonical SELinux context without its trailing NUL. Linux xattr callers pass
// strlen(context) + 1, while a non-NUL-terminated value of size bytes is also
// accepted as long as the context itself is non-empty and NUL-free.
static int node_label_canon(const void *value, size_t size, char out[NODE_LABEL_CAP]) {
    if (!value || !size || size >= NODE_LABEL_CAP)
        return -22;
    char tmp[NODE_LABEL_CAP];
    memcpy(tmp, value, size);
    tmp[size] = 0;
    if (!tmp[0] || memchr(tmp, 0, size - 1))
        return -22;
    size_t len = strlen(tmp);
    memcpy(out, tmp, len + 1);
    return (int)len;
}

// XATTR_CREATE = 1, XATTR_REPLACE = 2 on Linux.
static int node_label_store(char dst[NODE_LABEL_CAP], const char *canon, unsigned flags) {
    if (flags > 2)
        return -22;
    if (flags == 1 && dst[0])
        return -17;
    if (flags == 2 && !dst[0])
        return -61;
    size_t len = strlen(canon) + 1;
    memcpy(dst, canon, len);
    return 0;
}

#define SOCK_USER_CAP 4u
#define SOCK_LIST_CAP 1088u
struct sock_user_attr {
    char key[256];
    unsigned char value[NODE_LABEL_CAP];
    size_t size; // 0 with key[0] == 0 marks an unused slot
};
struct sock_node_entry {
    char path[512];
    unsigned mode, uid, gid, ino; // mode includes S_IFSOCK (0140000)
    char label[NODE_LABEL_CAP];
    struct sock_user_attr user[SOCK_USER_CAP];
};
struct sock_node_store {
    struct sock_node_entry entries[SOCK_NODE_CAP];
    unsigned next_ino;
};

static struct sock_node_entry *sock_node_entry_find(struct sock_node_store *s, const char *path) {
    if (!s || !path || path[0] != '/')
        return NULL;
    for (unsigned i = 0; i < SOCK_NODE_CAP; ++i)
        if (s->entries[i].path[0] && !strcmp(s->entries[i].path, path))
            return &s->entries[i];
    return NULL;
}

static int sock_node_bind_entry(struct sock_node_store *s, const char *path, unsigned perm,
                                unsigned uid, unsigned gid) {
    if (!s || !path || path[0] != '/' || strlen(path) >= sizeof s->entries[0].path ||
        strlen(path) <= 1 || path[strlen(path) - 1] == '/')
        return -22;
    if (sock_node_entry_find(s, path))
        return -98; // EADDRINUSE: bound pathname sockets conflict across processes
    struct sock_node_entry *slot = NULL;
    for (unsigned i = 0; i < SOCK_NODE_CAP; ++i) {
        if (!s->entries[i].path[0]) {
            slot = &s->entries[i];
            break;
        }
    }
    if (!slot)
        return -28; // ENOSPC
    memset(slot, 0, sizeof *slot);
    strcpy(slot->path, path);
    slot->mode = 0140000u | (perm & 07777u);
    slot->uid = uid;
    slot->gid = gid;
    s->next_ino = s->next_ino == UINT32_MAX ? 1 : s->next_ino + 1;
    slot->ino = s->next_ino;
    return 0;
}

static int sock_node_unlink_entry(struct sock_node_store *s, const char *path) {
    struct sock_node_entry *e = sock_node_entry_find(s, path);
    if (!e)
        return -2;
    // Dropping the name also drops the label and mode/owner overrides so a
    // subsequent bind at the same pathname starts with a fresh inode label.
    memset(e, 0, sizeof *e);
    return 0;
}

// Initial label assigned by the filesystem at inode creation (Linux
// inode_init_security). Pure storage step: creation permission checks belong
// to the creation path, and bind is serialized under the hub endpoint lock.
static inline int sock_node_initial_label_entry(struct sock_node_entry *e, const char *value,
                                                size_t size) {
    if (!e || !e->path[0])
        return -2;
    char canon[NODE_LABEL_CAP];
    int len = node_label_canon(value, size, canon);
    if (len < 0)
        return len;
    return node_label_store(e->label, canon, 0);
}

static int sock_node_label_set_entry(struct sock_node_entry *e, const void *value,
                                     size_t size, unsigned flags) {
    if (!e)
        return -2;
    char canon[NODE_LABEL_CAP];
    int len = node_label_canon(value, size, canon);
    if (len < 0)
        return len;
    return node_label_store(e->label, canon, flags);
}

static long sock_node_label_get_entry(const struct sock_node_entry *e, char out[NODE_LABEL_CAP]) {
    if (!e)
        return -2;
    if (!e->label[0])
        return -61; // ENODATA
    size_t n = strlen(e->label) + 1;
    memcpy(out, e->label, n);
    return (long)n;
}

static struct sock_user_attr *sock_user_find(struct sock_node_entry *e, const char *key) {
    if (!e || !key)
        return NULL;
    for (unsigned i = 0; i < SOCK_USER_CAP; ++i)
        if (e->user[i].key[0] && !strcmp(e->user[i].key, key))
            return &e->user[i];
    return NULL;
}

static int sock_key_valid(const char *key) {
    return key && !strncmp(key, "user.", 5) && key[5] && strlen(key) < 256;
}

static int sock_user_set_entry(struct sock_node_entry *e, const char *key, const void *value,
                               size_t size, unsigned flags) {
    if (!e || !sock_key_valid(key))
        return -34;
    if (size > NODE_LABEL_CAP)
        return -7; // E2BIG, matching workspace user.* xattr limit (256-byte cap)
    if (size && !value)
        return -22;
    if (flags > 2)
        return -22;
    struct sock_user_attr *slot = sock_user_find(e, key);
    if (slot && flags == 1)
        return -17;
    if (!slot && flags == 2)
        return -61;
    if (!slot) {
        for (unsigned i = 0; i < SOCK_USER_CAP; ++i) {
            if (!e->user[i].key[0]) {
                slot = &e->user[i];
                break;
            }
        }
        if (!slot)
            return -28;
        memset(slot, 0, sizeof *slot);
        strcpy(slot->key, key);
    }
    if (size)
        memcpy(slot->value, value, size);
    slot->size = size;
    return 0;
}

static long sock_user_get_entry(const struct sock_node_entry *e, const char *key, char out[NODE_LABEL_CAP]) {
    struct sock_node_entry *mut = (struct sock_node_entry *)e;
    struct sock_user_attr *slot = sock_user_find(mut, key);
    if (!slot)
        return -61;
    if (slot->size)
        memcpy(out, slot->value, slot->size);
    return (long)slot->size;
}

static int sock_user_remove_entry(struct sock_node_entry *e, const char *key) {
    struct sock_user_attr *slot = sock_user_find(e, key);
    if (!slot)
        return -61;
    memset(slot, 0, sizeof *slot);
    return 0;
}

static long sock_label_remove_entry(struct sock_node_entry *e) {
    if (!e || !e->label[0])
        return -61;
    e->label[0] = 0;
    return 0;
}

// NUL-separated listxattr buffer: security.selinux when labeled, then user.*.
static long sock_xattr_names(const struct sock_node_entry *e, char list[SOCK_LIST_CAP]) {
    size_t used = 0;
    if (!e)
        return -2;
    if (e->label[0]) {
        static const char sel[] = "security.selinux";
        memcpy(list + used, sel, sizeof sel);
        used += sizeof sel;
    }
    for (unsigned i = 0; i < SOCK_USER_CAP; ++i) {
        if (!e->user[i].key[0])
            continue;
        size_t n = strlen(e->user[i].key) + 1;
        memcpy(list + used, e->user[i].key, n);
        used += n;
    }
    return (long)used;
}

#define DEV_META_CAP 128u
struct dev_meta_entry {
    char path[512];
    unsigned mode, uid, gid;
};
struct dev_meta_store {
    struct dev_meta_entry entries[DEV_META_CAP];
};

static struct dev_meta_entry *dev_meta_find(struct dev_meta_store *s, const char *path) {
    if (!s || !path)
        return NULL;
    for (unsigned i = 0; i < DEV_META_CAP; ++i)
        if (s->entries[i].path[0] && !strcmp(s->entries[i].path, path))
            return &s->entries[i];
    return NULL;
}

static int dev_meta_change_entry(struct dev_meta_store *s, const char *path,
                                 const struct dev_meta_entry *base, int chmod,
                                 unsigned first, unsigned second) {
    if (!s || !path || path[0] != '/' || strlen(path) >= 512)
        return -22;
    struct dev_meta_entry *e = dev_meta_find(s, path);
    if (!e) {
        for (unsigned i = 0; i < DEV_META_CAP; ++i)
            if (!s->entries[i].path[0]) {
                e = &s->entries[i];
                break;
            }
        if (!e)
            return -28;
        memset(e, 0, sizeof *e);
        strcpy(e->path, path);
        e->mode = base->mode;
        e->uid = base->uid;
        e->gid = base->gid;
    }
    if (chmod) {
        e->mode = (e->mode & 0170000u) | (first & 07777u);
    } else {
        if (first != UINT32_MAX)
            e->uid = first;
        if (second != UINT32_MAX)
            e->gid = second;
    }
    return 0;
}

struct cg_label_slot {
    unsigned tree, inode; // inode 0 marks an unused slot
    char label[NODE_LABEL_CAP];
};
struct cg_label_store {
    struct cg_label_slot slots[CG_LABEL_CAP];
};

static struct cg_label_slot *cg_label_find_slot(struct cg_label_store *s, unsigned tree, unsigned inode) {
    if (!s || !inode)
        return NULL;
    for (unsigned i = 0; i < CG_LABEL_CAP; ++i)
        if (s->slots[i].inode == inode && s->slots[i].tree == tree)
            return &s->slots[i];
    return NULL;
}

static int cg_label_set_slot(struct cg_label_store *s, unsigned tree, unsigned inode,
                             const void *value, size_t size, unsigned flags) {
    if (!s || !inode)
        return -22;
    char canon[NODE_LABEL_CAP];
    int len = node_label_canon(value, size, canon);
    if (len < 0)
        return len;
    struct cg_label_slot *slot = cg_label_find_slot(s, tree, inode);
    if (slot) {
        return node_label_store(slot->label, canon, flags);
    }
    if (flags == 1)
        flags = 0; // absent key + XATTR_CREATE: allocate below
    else if (flags == 2)
        return -61;
    for (unsigned i = 0; i < CG_LABEL_CAP; ++i) {
        if (!s->slots[i].inode) {
            s->slots[i].tree = tree;
            s->slots[i].inode = inode;
            return node_label_store(s->slots[i].label, canon, flags);
        }
    }
    return -28;
}

static long cg_label_get_slot(const struct cg_label_store *s, unsigned tree, unsigned inode,
                              char out[NODE_LABEL_CAP]) {
    if (!s || !inode || !out)
        return -22;
    for (unsigned i = 0; i < CG_LABEL_CAP; ++i) {
        const struct cg_label_slot *slot = &s->slots[i];
        if (slot->inode == inode && slot->tree == tree && slot->label[0]) {
            size_t n = strlen(slot->label) + 1;
            memcpy(out, slot->label, n);
            return (long)n;
        }
    }
    return -61;
}
