// SPDX-License-Identifier: GPL-2.0-only
#include "storage-path.h"
// Weak default lets host tests using this file link without policy.c; the
// runner links the strong implementation in selinuxfs/policy.c.
__attribute__((weak)) int security_socket_relabel_fs(const char *subject, const char *old,
                                                     const char *target, int need_fowner,
                                                     const char *filesystem_type) {
    (void)filesystem_type;
    return security_socket_relabel(subject, old, target, need_fowner) ? 0 : -EACCES;
}

// A pathname socket has a sock_file inode distinct from the sockfs
// descriptor. Hub pathname sockets share their inode label through the hub
// store; non-pathname/unpublished local sockets use the description label.
static long socket_path_xattr(int fd, long nr, const char *key, uint64_t *x, int list) {
    const char name[] = "security.selinux";
    if (!list && strcmp(key, name))
        return -EOPNOTSUPP;
    if (nr == FL_removexattr || nr == FL_lremovexattr || nr == FL_fremovexattr)
        return -EPERM;
    unsigned lead = description(fd);
    struct guest_handle *h = &handles[lead];
    int write = nr == FL_setxattr || nr == FL_lsetxattr || nr == FL_fsetxattr;
    char proposed[256];
    unsigned uid = 0, gid;
    if (write) {
        if (!x[3] || x[3] >= sizeof proposed || x[4] > 2)
            return -EINVAL;
        if (__arch_copy_from_user(proposed, (void *)x[2], x[3]))
            return -EFAULT;
        proposed[x[3]] = 0;
        if (!*proposed || memchr(proposed, 0, x[3] - 1))
            return -EINVAL;
        uint64_t caps = guest_access_ids(1, &uid, &gid);
        if (uid != h->uid && !(caps & (1UL << 3)))
            return -EPERM;
        if (!h->event_state && create_description_state(lead))
            return -ENOMEM;
    }
    struct event_state *state = h->event_state;
    if (!state)
        return list ? 0 : -ENODATA;
    if (atomic_exchange(&state->label_busy, 1))
        return -EAGAIN;
    char *label = state->socket_label;
    long result;
    if (write) {
        if (x[4] == 1 && *label)
            result = -EEXIST;
        else if (x[4] == 2 && !*label)
            result = -ENODATA;
        else if (!security_socket_relabel(guest_domain(), label, proposed, uid != h->uid))
            result = -EACCES;
        else {
            strcpy(label, proposed);
            result = 0;
        }
    } else if (!*label) {
        result = list ? 0 : -ENODATA;
    } else {
        size_t len = list ? sizeof name : strlen(label) + 1;
        uint64_t cap = x[list ? 2 : 3];
        if (!cap)
            result = (long)len;
        else if (cap < len)
            result = -ERANGE;
        else
            result = copyout(x[list ? 1 : 2], list ? name : label, len);
    }
    atomic_store(&state->label_busy, 0);
    return result;
}

static long sock_chmod_path(const char *path, unsigned mode_perm);
static long sock_chown_path(const char *path, unsigned uid, unsigned gid);
static long sock_unlink_path(const char *path, int trailing_slash);
static long sock_xattr_path(const char *path, long nr, const char *key, uint64_t *x, int list);
static long sock_xattr_fd(unsigned fd, long nr, const char *key, uint64_t *x, int list);
static long cg_xattr_path(const char *path, long nr, const char *key, uint64_t *x, int list);

static int sock_handle_path(unsigned i, const char *path) {
    size_t n = strlen(path);
    return handles[i].file == &socket_node && handles[i].length == n && n > 0 &&
           !memcmp(handles[i].address, path, n);
}

// Mirror the shared hub inode label onto local open descriptors for the same
// pathname, so fgetxattr on an fd that outlives unlink keeps the last label
// instead of dropping to an empty description label. Best-effort cache only.
static void sock_local_label_mirror(const char *path, const char *label) {
    if (!path || !label)
        return;
    FOR_OPEN_FD(int, i, 0) {
        if (!sock_handle_path(i, path))
            continue;
        if (!handles[i].event_state && create_description_state(i))
            continue;
        struct event_state *st = handles[i].event_state;
        if (st && !atomic_exchange(&st->label_busy, 1)) {
            strcpy(st->socket_label, label);
            atomic_store(&st->label_busy, 0);
        }
    }
}

static long sock_chmod_path(const char *path, unsigned mode_perm) {
    int local = 0;
    FOR_OPEN_FD(int, i, 0) {
        if (!sock_handle_path(i, path))
            continue;
        handles[i].mode = mode_perm & 07777;
        local = 1;
    }
    struct hub_sock_info info;
    int hub = hub_sock_stat(path, &info) == 0;
    if (!hub && !local)
        return -38;
    if (hub) {
        int rc = hub_sock_chmod(path, mode_perm & 07777);
        return rc == -19 ? 0 : rc;
    }
    return 0;
}

static long sock_chown_path(const char *path, unsigned uid, unsigned gid) {
    int local = 0;
    FOR_OPEN_FD(int, i, 0) {
        if (!sock_handle_path(i, path))
            continue;
        if (uid != UINT32_MAX)
            handles[i].uid = uid;
        if (gid != UINT32_MAX)
            handles[i].gid = gid;
        local = 1;
    }
    struct hub_sock_info info;
    int hub = hub_sock_stat(path, &info) == 0;
    if (!hub && !local)
        return -38;
    if (hub) {
        int rc = hub_sock_chown(path, uid, gid);
        return rc == -19 ? 0 : rc;
    }
    return 0;
}

static long sock_unlink_path(const char *path, int trailing_slash) {
    struct hub_sock_info info;
    int hub = hub_sock_stat(path, &info) == 0;
    int local = 0;
    FOR_OPEN_FD(int, i, 0)
        if (sock_handle_path(i, path))
            local = 1;
    if (!hub && !local)
        return -38;
    if (trailing_slash)
        return -20; // socket pathname is not a directory
    FOR_OPEN_FD(int, i, 0) {
        if (sock_handle_path(i, path))
            handles[i].length = 0;
    }
    if (hub) {
        int rc = hub_sock_unlink(path);
        return rc == -19 ? 0 : rc;
    }
    return 0;
}

static long sock_label_write(const char *path, unsigned owner_uid, uint64_t *x) {
    char proposed[256];
    if (!x[3] || x[3] >= sizeof proposed || x[4] > 2)
        return -22;
    if (__arch_copy_from_user(proposed, (void *)x[2], x[3]))
        return -14;
    proposed[x[3]] = 0;
    if (!proposed[0] || memchr(proposed, 0, x[3] - 1))
        return -22;
    unsigned uid = 0, gid = 0;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    if (uid && uid != owner_uid && !(caps & (1UL << 3)))
        return -13;
    char old[256] = {0};
    long prev = hub_sock_label_get(path, old);
    if (prev < 0 && prev != -61)
        return prev;
    // Linux checks filesystem:associate against sbsec->sid of the mount that
    // holds the inode. Runner labels /data storage trees like ext4 (labeledfs
    // fs_use SID, matching openat2.inc storage_child relabels) and other
    // pathname sockets (including tmpfs /dev/shm) on tmpfs; MAC checks still apply.
    int rc = security_socket_relabel_fs(guest_domain(), old, proposed, uid != owner_uid,
                                        storage_child(path) && !shm_pool(path) ? "ext4" : "tmpfs");
    if (rc)
        return rc;
    long set_rc = hub_sock_label_set(path, proposed, x[3], (unsigned)x[4]);
    if (!set_rc)
        sock_local_label_mirror(path, proposed);
    return set_rc;
}

static long label_value_copy(const char *label, long len, uintptr_t dest, uint64_t cap) {
    if (!cap)
        return len;
    if (cap < (uint64_t)len)
        return -34;
    return copyout(dest, label, (size_t)len);
}

static long label_list_copy(int present, uint64_t dest, uint64_t cap) {
    static const char name[] = "security.selinux";
    size_t bytes = present ? sizeof name : 0;
    if (!cap)
        return (long)bytes;
    if (cap < bytes)
        return -34;
    return bytes ? copyout(dest, name, bytes) : 0;
}

static int sock_owner_ok(unsigned owner_uid) {
    unsigned uid = 0, gid = 0;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    return !uid || uid == owner_uid || (caps & (1UL << 3));
}

static long sock_xattr_hub(const char *path, const struct hub_sock_info *si, long nr,
                           const char *key, uint64_t *x, int list) {
    if (list) {
        char names[1088];
        long bytes = hub_sock_xattr_list(path, names);
        return bytes < 0 ? bytes : label_value_copy(names, bytes, x[1], x[2]);
    }
    if (!key)
        return -22;
    int removing = nr == FL_removexattr || nr == FL_lremovexattr || nr == FL_fremovexattr;
    int writing = nr == FL_setxattr || nr == FL_lsetxattr || nr == FL_fsetxattr;
    if (!strcmp(key, "security.selinux")) {
        if (removing) {
            int rrc = sock_owner_ok(si->uid) ? hub_sock_label_remove(path) : -13;
            if (!rrc)
                sock_local_label_mirror(path, "");
            return rrc;
        }
        if (writing)
            return sock_label_write(path, si->uid, x);
        char label[256];
        long n = hub_sock_label_get(path, label);
        if (n < 0)
            return n;
        sock_local_label_mirror(path, label);
        return label_value_copy(label, n, x[2], x[3]);
    }
    if (!strncmp(key, "user.", 5)) {
        if (!sock_owner_ok(si->uid))
            return -13;
        if (removing)
            return hub_sock_user_remove(path, key);
        if (writing) {
            if (x[3] > 256)
                return -7;
            unsigned char value[256];
            if (x[3] && __arch_copy_from_user(value, (void *)x[2], x[3]))
                return -14;
            if (x[4] > 2)
                return -22;
            return hub_sock_user_set(path, key, value, x[3], (unsigned)x[4]);
        }
        char value[256];
        long n = hub_sock_user_get(path, key, value);
        return n < 0 ? n : label_value_copy(value, n, x[2], x[3]);
    }
    return -95;
}

static int dev_extra_change(const char *path, unsigned base_mode, unsigned base_uid,
                            unsigned base_gid, int chmod, unsigned first, unsigned second) {
    struct hub_dev_meta base = {base_mode, base_uid, base_gid};
    int rc = hub_dev_meta_change(path, &base, chmod, first, second);
    return rc == -19 ? 0 : rc;
}

static int dev_extra_view(const char *path, unsigned *mode, uint64_t *ids) {
    struct hub_dev_meta m;
    if (!path || hub_dev_meta_get(path, &m) != 0)
        return 0;
    *mode = m.mode;
    *ids = m.uid | ((uint64_t)m.gid << 32);
    return 1;
}

static long sock_xattr_path(const char *path, long nr, const char *key, uint64_t *x, int list) {
    struct hub_sock_info si;
    if (!hub_sock_stat(path, &si))
        return sock_xattr_hub(path, &si, nr, key, x, list);
    FOR_OPEN_FD(int, i, 0) {
        if (sock_handle_path(i, path))
            return socket_path_xattr(i, nr, key, x, list);
    }
    return -38;
}

static long sock_xattr_fd(unsigned fd, long nr, const char *key, uint64_t *x, int list) {
    unsigned lead = description(fd);
    struct hub_sock_info si;
    if (handles[lead].file == &socket_node && handles[lead].length) {
        size_t n = handles[lead].length;
        if (n >= sizeof handles[lead].address)
            n = sizeof handles[lead].address;
        char path[512];
        memcpy(path, handles[lead].address, n);
        path[n] = 0;
        if (path[0] == '/' && !hub_sock_stat(path, &si))
            return sock_xattr_hub(path, &si, nr, key, x, list);
    }
    return socket_path_xattr(lead, nr, key, x, list);
}

// Cgroupfs pseudo nodes keep labels keyed by their exact cgroup inode number
// (which embeds the group serial), so removed/recreated groups never inherit
// a stale label. Nonexistent groups still return guest_cgroup's ENOENT.
static long cg_xattr_path(const char *path, long nr, const char *key, uint64_t *x, int list) {
    struct cg_req req = {.action = CG_LOOKUP};
    int rc = guest_cgroup(path, &req);
    if (rc)
        return rc;
    if (list)
        return label_list_copy(hub_cg_label_present(req.tree, req.inode) > 0, x[1], x[2]);
    if (!key || strcmp(key, "security.selinux"))
        return -95;
    if (nr == FL_setxattr || nr == FL_lsetxattr || nr == FL_fsetxattr) {
        char proposed[256];
        if (!x[3] || x[3] >= sizeof proposed || x[4] > 2)
            return -22;
        if (__arch_copy_from_user(proposed, (void *)x[2], x[3]))
            return -14;
        proposed[x[3]] = 0;
        if (!proposed[0] || memchr(proposed, 0, x[3] - 1))
            return -22;
        unsigned uid = 0, gid = 0;
        uint64_t caps = guest_access_ids(1, &uid, &gid);
        if (uid && uid != req.uid && !(caps & (1UL << 3)))
            return -13;
        return hub_cg_label_set(req.tree, req.inode, proposed, x[3], (unsigned)x[4]);
    }
    if (nr >= FL_removexattr)
        return -EACCES; // Linux SELinux: labels may be changed but never removed.
    char label[256];
    long n = hub_cg_label_get(req.tree, req.inode, label);
    return n < 0 ? n : label_value_copy(label, n, x[2], x[3]);
}
