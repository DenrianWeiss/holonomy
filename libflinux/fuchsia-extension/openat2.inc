// SPDX-License-Identifier: GPL-2.0-only
// Huawei arm64 asm/fcntl.h exchanges the O_DIRECTORY/O_NOFOLLOW pair
// with O_DIRECT/O_LARGEFILE relative to the internal asm-generic ABI.
unsigned guest_open_flags(unsigned f) {
    return (f & ~0x3c000u) | ((f & 0xc000) << 2) | ((f & 0x30000) >> 2);
}
unsigned guest_export_flags(unsigned f) { return guest_open_flags(f); }

enum {
    OA_XDEV = 1, OA_MAGIC = 2, OA_LINKS = 4, OA_BENEATH = 8, OA_ROOT = 16, OA_CACHE = 32,
    OA_DIR = 0x10000, OA_NOFOLLOW = 0x20000, OA_PATH = 0x200000, OA_TMP = 0x400000
};
int guest_path_fd(long fd) {
    return (unsigned long)fd < MAXFD && handles[fd].file &&
           (handles[description(fd)].flags & OA_PATH);
}
static int path_fd_restricted(long nr, const uint64_t *x) {
    if ((nr == FL_sendfile && guest_path_fd(x[1])) ||
        (nr == FL_copy_file_range && guest_path_fd(x[2])))
        return 1;
    if (!guest_path_fd(x[0]))
        return 0;
    switch (nr) {
    case FL_fcntl:
        return x[1] > 3 && x[1] != 1030;
    case FL_read: case FL_write: case FL_readv: case FL_writev:
    case FL_pread64: case FL_pwrite64: case FL_preadv: case FL_pwritev:
    case FL_preadv2: case FL_pwritev2: case FL_sendfile: case FL_copy_file_range:
    case FL_fchmod: case FL_fchown: case FL_ftruncate: case FL_fallocate:
    case FL_getdents64: case FL_lseek: case FL_fsync: case FL_fdatasync:
    case FL_sync_file_range: case FL_flock: case FL_ioctl: case FL_fadvise64:
    case FL_fsetxattr: case FL_fgetxattr: case FL_flistxattr: case FL_fremovexattr:
        return 1;
    default:
        return 0;
    }
}

// Compare actual mount instances, including peers and bind mounts within
// the same filesystem. A device comparison alone misses those boundaries.
struct oa_mount {
    const struct guest_bind *top, *child;
    unsigned device, old;
};
static int oa_map(char key[512], const char *logical, struct oa_mount *m) {
    int rc = root_join(key, fs_view->root, logical);
    if (rc)
        return rc;
    m->old = *fs_view->put_old && below(key, fs_view->put_old) &&
             strcmp(fs_view->root, fs_view->put_old);
    if (m->old && (rc = root_join(key, fs_view->old_root, key + strlen(fs_view->put_old))))
        return rc;
    m->top = covering_mount(key, 0);
    m->child = NULL;
    if (m->top) {
        if ((rc = map_mount(key, m->top)))
            return rc;
        if (m->top->group)
            m->child = covering_mount(key, m->top->group);
        if (m->child && (rc = map_mount(key, m->child)))
            return rc;
    }
    m->device = pm_device(key) * 16 + storage_tree(key) + 4 * below(key, "/dev") +
                8 * below(key, "/tmp");
    return 0;
}
static int oa_crossed(struct oa_mount a, struct oa_mount b) {
    return a.top != b.top || a.child != b.child || a.old != b.old || a.device != b.device;
}
static int oa_magic(const char *key) {
    if (strncmp(key, "/proc/", 6))
        return 0;
    const char *p = strchr(key + 6, '/');
    if (!p)
        return 0;
    return !strcmp(p, "/exe") || !strcmp(p, "/cwd") || !strcmp(p, "/root") ||
           !strncmp(p, "/fd/", 4) || !strncmp(p, "/map_files/", 11) ||
           (!strncmp(p, "/task/", 6) && (strstr(p, "/fd/") || strstr(p, "/exe") ||
                                        strstr(p, "/cwd") || strstr(p, "/root")));
}
static const struct file *oa_node(const char *key) {
    int i = workspace_find(key, strlen(key));
    return i >= 0 ? &params[i].file : lookup_link(key);
}
static int oa_implicit_dir(const char *key) {
    static const char *const roots[] = {"/", "/dev", "/data", "/tmp", "/storage", "/mnt",
        "/proc", "/proc/self", "/proc/thread-self", "/sys", "/config"};
    for (unsigned i = 0; i < sizeof roots / sizeof *roots; i++)
        if (!strcmp(key, roots[i]))
            return 1;
    if (!strncmp(key, "/proc/", 6)) {
        const char *p = strchr(key + 6, '/');
        return !p || !strcmp(p, "/fd") || !strcmp(p, "/attr") || !strcmp(p, "/map_files");
    }
    return 0;
}
// Consume raw components before normalisation. In particular, "link/.."
// must walk the target before interpreting "..". No second user copy.
static int oa_walk(int dir, char key[512], unsigned *flags, unsigned resolve) {
    char todo[512], logical[512] = "", rest[512];
    if (!*key)
        return -2;
    if (*key == '/' && (resolve & OA_BENEATH))
        return -18;
    int rc;
    if (*key != '/' || (resolve & OA_ROOT)) {
        if ((rc = logical_base(dir, logical)))
            return rc;
        if (!strcmp(logical, "/"))
            *logical = 0;
    }
    size_t floor = resolve & (OA_ROOT | OA_BENEATH) ? strlen(logical) : 0;
    strcpy(todo, key);
    struct oa_mount base, here;
    if ((rc = oa_map(key, logical, &base)))
        return rc;
    unsigned links = 0;
    const struct file *parent = NULL;
    for (;;) {
        const char *p = todo;
        while (*p == '/')
            p++;
        size_t n = strcspn(p, "/");
        if (!n)
            break;
        if (n > 255)
            return -36;
        strcpy(rest, p + n);
        parent = oa_node(key);
        if (parent) {
            if ((parent->mode >> 12) != 4)
                return -20;
            if ((rc = access_mode(parent, 1, 0x200)))
                return rc;
        } else if (!oa_implicit_dir(key)) {
            if (resolve & OA_CACHE)
                return -11;
            if (storage_tree(key)) {
                if (!(parent = import_dir(key)))
                    return -2;
                if ((rc = access_mode(parent, 1, 0x200)))
                    return rc;
            } else {
#ifdef FL_CORE_IMAGES
                // Native ext4 mounts (e.g. /metadata, /sec_storage) keep their
                // inodes in the ext4 server rather than workspace or ROM. Check
                // each prefix through ext4 stat; sec_ext4_path resolves the leaf
                // (and O_CREAT/access) after oa_walk returns the mapped path.
                if (!sec_mount_entry(key))
                    return -2;
                struct fl_ext4_stat st;
                long ssr = sec_stat_guest(key, 0, &st);
                if (ssr)
                    return (int)ssr;
                if ((st.mode & 0170000u) == 0120000u) {
                    if (resolve & OA_LINKS)
                        return -40;
                    ssr = sec_stat_guest(key, 1, &st);
                    if (ssr)
                        return (int)ssr;
                }
                if ((st.mode & 0170000u) != 0040000u)
                    return -20;
                if ((rc = sec_access_st(&st, 1, 0x200)))
                    return rc;
#else
                return -2;
#endif
            }
        }
        size_t prefix = strlen(logical);
        int up = n == 2 && !strncmp(p, "..", 2);
        if (up) {
            if (prefix > floor)
                *strrchr(logical, '/') = 0;
            else if (resolve & OA_BENEATH)
                return -18;
        } else if (n != 1 || *p != '.') {
            if (prefix + n + 2 > sizeof logical)
                return -36;
            logical[prefix] = '/';
            memcpy(logical + prefix + 1, p, n);
            logical[prefix + n + 1] = 0;
        }
        if ((rc = oa_map(key, logical, &here)))
            return rc;
        if ((resolve & OA_XDEV) && oa_crossed(base, here))
            return -18;
        int final = !*rest;
        int exclusive = (*flags & 192) == 192;
        int follow = !final || (!(*flags & OA_NOFOLLOW) && !exclusive);
        int magic = oa_magic(key);
        int proc_link = !strcmp(key, "/proc/mounts") || !strcmp(key, "/proc/self") ||
                        !strcmp(key, "/proc/thread-self");
        if (magic || proc_link) {
            if (final && exclusive)
                return -17;
            if (!follow && !(*flags & OA_PATH))
                return -40;
            if (follow && ((resolve & OA_LINKS) ||
                (magic && (resolve & (OA_MAGIC | OA_BENEATH | OA_ROOT)))))
                return -40;
            if (magic && (resolve & OA_XDEV))
                return -18;
            if (resolve & OA_CACHE)
                return -11;
        }
        const struct file *node = oa_node(key);
        if (node && node->mode >> 12 == 10) {
            if (final && exclusive)
                return -17;
            if (!follow) {
                if (!(*flags & OA_PATH))
                    return -40;
                break;
            }
            if ((resolve & OA_LINKS) || ++links > 40)
                return -40;
            if (resolve & OA_CACHE)
                return -11;
            if (!node->size)
                return -2;
            if (node->size + strlen(rest) >= sizeof todo)
                return -36;
            if (*node->data == '/' && (resolve & OA_BENEATH))
                return -18;
            logical[*node->data == '/' ? floor : prefix] = 0;
            if ((rc = oa_map(key, logical, &here)))
                return rc;
            if ((resolve & OA_XDEV) && oa_crossed(base, here))
                return -18;
            memcpy(todo, node->data, node->size);
            strcpy(todo + node->size, rest);
            continue;
        }
        if (*rest && !rest[strspn(rest, "/")])
            *flags |= OA_DIR;
        strcpy(todo, rest);
    }
    const struct file *node = oa_node(key);
    if (node) {
        if ((*flags & 192) == 192)
            return -17;
        if ((*flags & 64) && node->mode >> 12 == 4)
            return -21;
        if (!(*flags & OA_PATH)) {
            unsigned want = (unsigned[]){4, 2, 6, 6}[*flags & 3];
            if (*flags & 512)
                want |= 2;
            if ((rc = access_mode(node, want, 0x200)))
                return rc;
        }
    } else if (resolve & OA_CACHE)
        return -11;
    else if ((*flags & 64) && parent && (rc = access_mode(parent, 3, 0x200)))
        return rc;
#ifdef FL_CORE_IMAGES
    if (!node && (*flags & OA_DIR) && sec_mount_entry(key)) {
        struct fl_ext4_stat st;
        if (!sec_stat_guest(key, 1, &st) && (st.mode & 0170000u) != 0040000u)
            return -20;
    }
#endif
    return 0;
}

static int guest_openat2(const uint64_t *x, char key[512], uint64_t args[6]) {
    struct { uint64_t flags, mode, resolve; } how;
    if (x[3] < sizeof how)
        return -22;
    if (x[3] > 4096)
        return -7;
    if (x[2] > UINTPTR_MAX - x[3])
        return -14;
    for (size_t off = sizeof how; off < x[3];) {
        unsigned char buf[64];
        size_t n = x[3] - off < sizeof buf ? x[3] - off : sizeof buf;
        if (__arch_copy_from_user(buf, (void *)(x[2] + off), n))
            return -14;
        for (size_t i = 0; i < n; ++i)
            if (buf[i])
                return -7;
        off += n;
    }
    if (__arch_copy_from_user(&how, (void *)x[2], sizeof how))
        return -14;
    if ((how.flags & ~0x7fffc3ULL) || (how.resolve & ~63ULL) ||
        (how.resolve & (OA_ROOT | OA_BENEATH)) == (OA_ROOT | OA_BENEATH))
        return -22;
    unsigned f = guest_open_flags(how.flags);
    if (f & OA_PATH) {
        f &= OA_PATH | OA_DIR | OA_NOFOLLOW | 0x80000;
        how.mode = 0;
    } else if (how.mode && !(f & (64 | OA_TMP))) {
        how.mode = 0;
    }
    if ((how.mode & ~07777ULL) ||
        ((f & OA_DIR) && (f & 64)) || ((f & OA_TMP) && (!(f & OA_DIR) || !(f & 3))))
        return -22;
    if ((how.resolve & OA_CACHE) && (f & (64 | 512 | OA_TMP)))
        return -11;
    if (f & OA_TMP)
        return -95;
    int rc = getpath(key, x[1]);
    if (rc || (rc = oa_walk((int)x[0], key, &f, how.resolve)))
        return rc;
    memcpy(args, x, 6 * sizeof *x);
    args[2] = f;
    args[3] = how.mode;
    return 0;
}

#include <liblinux/trace.h>

// Linux 6.6 selinux/hooks.c: removing security.selinux is denied with EACCES,
// non-owner setxattr is EPERM, policy relabel failure is EACCES, missing xattr
// is ENODATA (never ENOENT), and shmem/memfd tmpfs nodes store user.* and LSM labels.
extern int security_tmpfs_label(char *label, size_t capacity) __attribute__((weak));

static int vfs_xattr_write_nr(long nr) {
    return nr == FL_setxattr || nr == FL_lsetxattr || nr == FL_fsetxattr;
}
static int vfs_xattr_remove_nr(long nr) {
    return nr == FL_removexattr || nr == FL_lremovexattr || nr == FL_fremovexattr;
}

static struct memfd_state *vfs_memfd_state_for(const struct file *f) {
    if (!f)
        return NULL;
    FOR_OPEN_FD(int, i, 3)
        if (handles[i].memfd && &handles[i].memfd->file == f)
            return handles[i].memfd->state;
    return NULL;
}

struct vfs_sectx_slot {
    const struct file *node;
    char label[256];
};
static struct vfs_sectx_slot vfs_sectx_slots[512];

static struct vfs_sectx_slot *vfs_sectx_find(const struct file *node) {
    if (!node)
        return NULL;
    for (size_t i = 0; i < sizeof vfs_sectx_slots / sizeof *vfs_sectx_slots; ++i)
        if (vfs_sectx_slots[i].node == node)
            return &vfs_sectx_slots[i];
    return NULL;
}

static struct vfs_sectx_slot *vfs_sectx_alloc(const struct file *node) {
    struct vfs_sectx_slot *found = vfs_sectx_find(node);
    if (found)
        return found;
    for (size_t i = 0; i < sizeof vfs_sectx_slots / sizeof *vfs_sectx_slots; ++i)
        if (!vfs_sectx_slots[i].node) {
            vfs_sectx_slots[i].node = node;
            return &vfs_sectx_slots[i];
        }
    return NULL;
}

extern int security_file_context_label(const char *, char *, size_t) __attribute__((weak));
extern int security_inode_create_label(const char *, const char *, const char *,
                                       const char *, unsigned, const char *, char *, size_t) __attribute__((weak));

static int vfs_parent_label(const struct file *f, char out[256]) {
    out[0] = 0;
    if (!f || !f->path || f->path[0] != '/' || strlen(f->path) >= 512)
        return -1;
    char dir[512];
    strcpy(dir, f->path);
    for (unsigned depth = 0; depth < 64; ++depth) {
        char *slash = strrchr(dir, '/');
        if (!slash)
            return -1;
        if (slash == dir) {
            if (dir[1] == 0)
                return -1;
            dir[1] = 0;
        } else {
            *slash = 0;
        }
        struct file *w = workspace(dir, 0);
        if (w) {
            int wi = param_index(w);
            if (wi >= 0 && params[wi].label[0]) {
                strcpy(out, params[wi].label);
                return 0;
            }
        }
        struct file *imp = import_dir(dir);
        if (imp) {
            int ii = param_index(imp);
            if (ii >= 0 && params[ii].label[0]) {
                strcpy(out, params[ii].label);
                return 0;
            }
        }
        if (w) {
            struct vfs_sectx_slot *sl = vfs_sectx_find(w);
            if (sl && sl->label[0]) {
                strcpy(out, sl->label);
                return 0;
            }
        }
        if (imp && imp != w) {
            struct vfs_sectx_slot *sl = vfs_sectx_find(imp);
            if (sl && sl->label[0]) {
                strcpy(out, sl->label);
                return 0;
            }
        }
        if (security_file_context_label) {
            if (security_file_context_label(dir, out, 256) == 0 && out[0])
                return 0;
            out[0] = 0;
        }
        if (!strcmp(dir, "/"))
            break;
    }
    return -1;
}

extern int security_inode_relabel_fs(const char *, const char *, const char *, int,
                                     const char *, unsigned) __attribute__((weak));

// Superblock filesystem name backing SELinux labeling (fs_use key) for a path.
static const char *vfs_selinux_fs_name(const char *path) {
    if (!path || path[0] != '/')
        return "tmpfs";
    if (image_mount_path(path))
        return "erofs";
    if (below(path, "/config"))
        return "configfs";
    // tmpfs mounts under /mnt and /dev/shm must not fall into the ext4 branch.
    if (shm_pool(path) || boot_tmpfs_root(path) || below(path, "/mnt/data") ||
        below(path, "/dev") || general_tmpfs_child(path) || below(path, "/tmp"))
        return "tmpfs";
    if (storage_child(path))
        return "ext4";
    return "tmpfs";
}

// Paramfs-style parameter label workspace files carry their parameter label
// context as their basename (/dev/__parameters__/u:object_r:<type>:s0).
static const char *vfs_param_file_label(const char *path) {
    static const char prefix[] = "/dev/__parameters__/";
    static const char context[] = "u:object_r:";
    if (!path || strncmp(path, prefix, sizeof prefix - 1))
        return NULL;
    const char *base = path + sizeof prefix - 1;
    size_t len = strlen(base);
    if (len <= sizeof context - 1 + 3 || strncmp(base, context, sizeof context - 1) ||
        strcmp(base + len - 3, ":s0") || strchr(base, '/') || len >= 256)
        return NULL;
    return base;
}

static int vfs_current_label(const struct file *f, char out[256]) {
    out[0] = 0;
    int i = f ? param_index(f) : -1;
    if (i >= 0 && params[i].label[0]) {
        strcpy(out, params[i].label);
        return 0;
    }
    struct vfs_sectx_slot *s = vfs_sectx_find(f);
    if (s && s->label[0]) {
        strcpy(out, s->label);
        return 0;
    }
    if (f && f->path) {
        const char *plabel = vfs_param_file_label(f->path);
        if (plabel) {
            strcpy(out, plabel);
            return 0;
        }
    }
    if (f && f->path && !strcmp(vfs_selinux_fs_name(f->path), "tmpfs") &&
        security_tmpfs_label && security_tmpfs_label(out, 256) == 0 && out[0])
        return 0;
    // Static ROM inodes on image mounts (and static mount root dirs like /dev)
    // carry their initial label from the image/file_contexts rather than tmpfs.
    if (i < 0 && f && f->path &&
        ((f->mode & 0170000u) == 0040000u || image_mount_path(f->path)) &&
        security_file_context_label && security_file_context_label(f->path, out, 256) == 0 &&
        out[0]) {
        struct vfs_sectx_slot *sl = vfs_sectx_alloc(f);
        if (sl)
            strcpy(sl->label, out);
        return 0;
    }
    // Unlabeled child inodes on a labeled filesystem (ext4): permission-checked
    // creator transition/inheritance via security_inode_create_label, then plain
    // parent label inheritance. Deterministic for a given caller/path so restorecon
    // getxattr/setxattr agree without polluting explicit secctx slot priority.
    if (f && f->path && strcmp(vfs_selinux_fs_name(f->path), "tmpfs")) {
        char plabel[256] = {0};
        if (vfs_parent_label(f, plabel) != 0)
            plabel[0] = 0;
        const char *base = strrchr(f->path, '/');
        base = base ? base + 1 : f->path;
        if (security_inode_create_label && base[0] &&
            security_inode_create_label(guest_domain(),
                                        plabel[0] ? plabel : NULL, f->path, base, f->mode,
                                        vfs_selinux_fs_name(f->path), out, 256) == 0 && out[0])
            return 0;
    }
    if (vfs_parent_label(f, out) == 0)
        return 0;
    if (security_tmpfs_label && security_tmpfs_label(out, 256) == 0 && out[0])
        return 0;
    out[0] = 0;
    return -ENODATA;
}

extern int security_chr_relabel(const char *, const char *, const char *, int) __attribute__((weak));
extern int security_blk_relabel(const char *, const char *, const char *, int) __attribute__((weak));
static void specnode_label_sync(const struct file *, const char *);

static int vfs_node_selinux_label(const struct file *f, char out[256]) {
    out[0] = 0;
    if (!f)
        return -ENOENT;
    struct vfs_sectx_slot *s = vfs_sectx_find(f);
    if (s && s->label[0]) {
        strcpy(out, s->label);
        return 0;
    }
    int i = param_index(f);
    if (i >= 0 && params[i].label[0]) {
        strcpy(out, params[i].label);
        return 0;
    }
    if (vfs_current_label(f, out) == 0 && out[0])
        return 0;
    out[0] = 0;
    return -ENODATA;
}

// Parent directory SELinux context for a pathname socket inode being bound.
// Consults the exact local workspace/imported parent first, then ancestor
// labels (importing shared storage directories on miss, like vfs_parent_label)
// and finally the tmpfs filesystem default context. Local memory/hub import
// only; safe to call from hub_sock_bind before issuing the bind RPC.
int vfs_socket_parent_label(const char *path, char out[256]) {
    out[0] = 0;
    if (!path || path[0] != '/' || strlen(path) >= 512)
        return -EINVAL;
    char dir[512];
    strcpy(dir, path);
    char *slash = strrchr(dir, '/');
    if (!slash)
        return -EINVAL;
    if (slash == dir)
        dir[1] = 0;
    else
        *slash = 0;
    struct file *w = workspace(dir, 0);
    if (w && (w->mode >> 12) == 4) {
        int wi = param_index(w);
        if (wi >= 0 && params[wi].label[0]) {
            strcpy(out, params[wi].label);
            return 0;
        }
        struct vfs_sectx_slot *sl = vfs_sectx_find(w);
        if (sl && sl->label[0]) {
            strcpy(out, sl->label);
            return 0;
        }
    }
    if (security_file_context_label) {
        if (security_file_context_label(dir, out, 256) == 0 && out[0])
            return 0;
        out[0] = 0;
    }
    struct file child = {0};
    child.path = (char *)path;
    child.mode = 0140000;
    if (vfs_parent_label(&child, out) == 0 && out[0])
        return 0;
    out[0] = 0;
    if (security_tmpfs_label && security_tmpfs_label(out, 256) == 0 && out[0])
        return 0;
    out[0] = 0;
    return -ENODATA;
}

static long vfs_label_value(const char *label, uint64_t dest, uint64_t cap) {
    size_t n = strlen(label) + 1;
    if (!cap)
        return (long)n;
    if (cap < n)
        return -ERANGE;
    long rc = copyout(dest, label, n);
    return rc < 0 ? -EFAULT : (long)n;
}

static long vfs_sectx_virtual(const struct file *f, long nr, uint64_t *x) {
    if (!f)
        return -ENOENT;
    int is_get = nr == FL_getxattr || nr == FL_lgetxattr || nr == FL_fgetxattr;
    int is_remove = vfs_xattr_remove_nr(nr);
    if (is_get) {
        // Configfs inodes have no stored xattr until set on this inode.
        int config = f->path && !strncmp(f->path, "/config/", 8);
#ifdef FL_CORE_IMAGES
        config |= f->path && fl_usb_index(f->path) >= 0;
#endif
        if (config) {
            struct vfs_sectx_slot *us = vfs_sectx_find(f);
            int ui = param_index(f);
            if ((!us || !us->label[0]) && (ui < 0 || !params[ui].label[0]))
                return -ENODATA;
        }
        char cur[256];
        if (vfs_node_selinux_label(f, cur) != 0)
            return -ENODATA;
        return vfs_label_value(cur, x[2], x[3]);
    }
    if (is_remove)
        return -EACCES; // selinux_inode_removexattr: all data must be labeled
    if (x[4] > 2)
        return -EINVAL;
    if (!x[3])
        return -EINVAL;
    if (x[3] >= 256)
        return -ERANGE;
    char proposed[256];
    if (__arch_copy_from_user(proposed, (void *)x[2], x[3]))
        return -EFAULT;
    proposed[x[3]] = 0;
    if (!proposed[0] || memchr(proposed, 0, x[3] - 1))
        return -EINVAL;
    unsigned euid = 0, egid = 0;
    (void)guest_access_ids(1, &euid, &egid);
    struct memfd_state *ms = vfs_memfd_state_for(f);
    int node_index = param_index(f);
    unsigned owner_uid = ms ? ms->uid : node_index >= 0 ? params[node_index].uid : 0;
    if (euid != owner_uid && !guest_fowner_capable())
        return -EPERM; // selinux_inode_setxattr inode_owner_or_capable (CAP_FOWNER)
    char old[256];
    struct vfs_sectx_slot *slot = vfs_sectx_find(f);
    int pi = param_index(f);
    int had = (slot && slot->label[0]) || (pi >= 0 && params[pi].label[0]);
    if (slot && slot->label[0])
        strcpy(old, slot->label);
    else if (vfs_current_label(f, old) != 0)
        old[0] = 0;
    if (x[4] == 1 && had)
        return -EEXIST;
    if (x[4] == 2 && !had)
        return -ENODATA;
    if (security_inode_relabel_fs) {
        int rc = security_inode_relabel_fs(guest_domain(), old, proposed, euid != owner_uid,
                                           vfs_selinux_fs_name(f->path), f->mode);
        if (rc)
            return rc;
    } else if (old[0]) {
        int ok = (f->mode >> 12) == 4
                     ? security_workspace_relabel(guest_domain(), old, proposed, euid != owner_uid)
                     : security_workspace_file_relabel(guest_domain(), old, proposed, euid != owner_uid);
        if (!ok)
            return -EACCES;
    }
    slot = vfs_sectx_alloc(f);
    if (!slot)
        return -ENOSPC;
    strcpy(slot->label, proposed);
    return 0;
}

#include "acl-xattr.inc"

static long vfs_user_memfd_or_shm(const struct file *f, struct memfd_state *ms, const char *key,
                                  long nr, uint64_t *x) {
    if (!key[5] || strlen(key) > 255)
        return -ERANGE;
    int writing = vfs_xattr_write_nr(nr), removing = vfs_xattr_remove_nr(nr);
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    int index = param_index(f);
    unsigned fmode = ms ? atomic_load(&ms->mode) : f->mode;
    unsigned fuid = ms ? ms->uid : index >= 0 ? params[index].uid : uid;
    unsigned fgid = ms ? ms->gid : index >= 0 ? params[index].gid : gid;
    unsigned bits = fmode >> (uid == fuid ? 6 : gid == fgid ? 3 : 0);
    if (uid && !(bits & (writing || removing ? 2 : 4)))
        return -EACCES;
    struct user_attr *vacant = NULL, *a = NULL;
    for (size_t i = 0; i < 4096; i++) {
        if (!attrs[i].file && !vacant)
            vacant = attrs + i;
        if (attrs[i].file == f && !strcmp(attrs[i].key, key)) {
            a = attrs + i;
            break;
        }
    }
    if (writing) {
        if (x[4] > 2)
            return -EINVAL;
        if (a && x[4] == 1)
            return -EEXIST;
        if (!a && x[4] == 2)
            return -ENODATA;
        if (!a)
            a = vacant;
        if (!a)
            return -ENOSPC;
        if (x[3] > sizeof a->bytes)
            return -E2BIG;
        unsigned char value[256];
        if (x[3] && __arch_copy_from_user(value, (void *)x[2], x[3]))
            return -EFAULT;
        a->file = f;
        strcpy(a->key, key);
        a->length = x[3];
        memcpy(a->bytes, value, a->length);
        return 0;
    }
    if (!a)
        return -ENODATA;
    if (removing) {
        memset(a, 0, sizeof *a);
        return 0;
    }
    if (!x[3])
        return (long)a->length;
    if (x[3] < a->length)
        return -ERANGE;
    long rc = copyout(x[2], a->bytes, a->length);
    return rc < 0 ? -EFAULT : rc;
}

static long vfs_list_generic(const struct file *lf, uint64_t dest, uint64_t cap) {
    return guest_list_xattr(lf, dest, cap);
}

// Existence and mode of a devpts/pty inode without copyout (kernel-stack buffers
// fail pty_path's user copyout). Mirrors pty_path's node-existence rules.
static int vfs_pty_node_mode(const char *path, unsigned *mode_out) {
    if (!path || !*path)
        return 0;
    pty_g_ensure_init();
    int kind = PTY_PATH_NONE;
    unsigned idx = 0;
    struct pty_devpts_mount mnt;
    if (pty_core_path_lookup(&pty_g_core, path, &kind, &idx, &mnt) != 0)
        return 0;
    if (kind == PTY_PATH_DIR) {
        *mode_out = 0040755u;
        return 1;
    }
    if (kind == PTY_PATH_PTMX_DEV || kind == PTY_PATH_PTMX_IN_FS) {
        *mode_out = 0020000u | (mnt.ptmxmode & 0777u);
        return 1;
    }
    if (kind == PTY_PATH_SLAVE) {
        struct pty_node_info ni;
        if (pty_core_slave_info(&pty_g_core, idx, mnt.instance_id, &ni))
            return 0;
        *mode_out = 0020000u | (ni.mode & 07777u);
        return 1;
    }
    return 0;
}

long vfs_xattr_tail(const struct file *f, const char *path, const char *key, long nr,
                    uint64_t *x, int list, int fd_op, int follow) {
    if (list) {
        const struct file *lf = f;
        if (!lf)
            lf = follow ? lookup(path) : lookup_link(path);
        if (!lf)
            lf = workspace(path, 0);
        if (!lf && path && path[0] == '/')
            lf = import_dir(path);
        if (!lf && path && path[0] == '/')
            lf = import_wsfile(path);
        return vfs_list_generic(lf, x[1], x[2]);
    }
    if (fd_op && !f)
        return -EBADF;
    if (!key)
        return -EFAULT;
    const struct file *node = f ? f : (follow ? lookup(path) : lookup_link(path));
    if (!node)
        node = workspace(path, 0);
    if (!node && path && path[0] == '/')
        node = import_dir(path);
    if (!node && path && path[0] == '/' &&
        (!strcmp(key, "system.posix_acl_access") || !strcmp(key, "system.posix_acl_default")))
        node = import_wsfile(path);
    // Existing pseudo/configfs/pty nodes not in the ROM or workspace index need
    // a stable inode object so getxattr reports -ENODATA rather than -ENOENT.
    if (!node && path && path[0] == '/') {
#ifdef FL_CORE_IMAGES
        int ui = fl_usb_index(path);
        if (ui >= 0) {
            static struct file usb_vfiles[FL_USB_COUNT];
            static unsigned usb_vinit;
            if (!usb_vinit) {
                for (unsigned k = 0; k < FL_USB_COUNT; k++) {
                    usb_vfiles[k].path = fl_usb_nodes[k].path;
                    usb_vfiles[k].mode = fl_usb_nodes[k].type == USB_ATTR ? 0100644u : fl_net_dir(k) ? 0040555u : 0040755u;
                }
                usb_vinit = 1;
            }
            node = &usb_vfiles[ui];
        } else if (!strcmp(path, "/config/usb_gadget/g1/UDC")) {
            // Standard configfs gadget attribute enumerated in readdir, outside
            // the fixed fl_usb_nodes table. Verified by exact inode path match.
            static struct file udc_vfile = {"/config/usb_gadget/g1/UDC", NULL, 0, 0100644u};
            node = &udc_vfile;
        } else
#endif
        if (!strcmp(path, "/dev/ashmem")) {
            node = &ashmem_node;
        } else {
            unsigned pmode = 0;
            if (vfs_pty_node_mode(path, &pmode)) {
                enum { PTY_XATTR_POOL = 128 };
                static struct file pty_vfiles[PTY_XATTR_POOL];
                static char pty_vpaths[PTY_XATTR_POOL][512];
                static unsigned pty_vn;
                for (unsigned k = 0; k < pty_vn; k++)
                    if (!strcmp(pty_vpaths[k], path)) {
                        pty_vfiles[k].mode = pmode;
                        node = &pty_vfiles[k];
                        break;
                    }
                if (!node && pty_vn < PTY_XATTR_POOL) {
                    unsigned k = pty_vn++;
                    snprintf(pty_vpaths[k], sizeof pty_vpaths[k], "%s", path);
                    pty_vfiles[k].path = pty_vpaths[k];
                    pty_vfiles[k].mode = pmode;
                    node = &pty_vfiles[k];
                }
            }
        }
    }
    if (!strcmp(key, "system.posix_acl_access") || !strcmp(key, "system.posix_acl_default"))
        return vfs_acl_call(node, key, nr, x);
    if (!strcmp(key, "security.sehash"))
        return sehash_xattr_call(node, nr, x);
    if (strcmp(key, "security.selinux")) {
        if (strncmp(key, "user.", 5))
            return -EOPNOTSUPP;
        struct memfd_state *ms = vfs_memfd_state_for(node);
        if (ms || (node && param_index(node) >= 0 && shm_pool(node->path)))
            return vfs_user_memfd_or_shm(node, ms, key, nr, x);
        return user_attr_call(node, key, nr, x);
    }
    if (vfs_xattr_remove_nr(nr))
        return -EACCES; // Linux SELinux: labels can be changed but never removed
    int i = node ? param_index(node) : -1;
    if (i < 0)
        return vfs_sectx_virtual(node, nr, x);

    if (vfs_xattr_write_nr(nr)) {
        unsigned pid = 0, uid = 0, gid = 0;
        guest_ids(&pid, &uid, &gid);
        char proposed[sizeof params[i].label];
        int subject = installer_label_subject();
        int regular = node->mode >> 12 == 8;
        int dir = node->mode >> 12 == 4;
        int installer = subject && (regular ? params[i].installer_inode :
                                    dir && hub_install_directory(node->path));
        if (installer && uid && (uid != params[i].uid && !guest_fowner_capable())) {
            installer_label_sample(2, node->mode >> 12, -EPERM);
            return -EPERM;
        }
        if (!x[3] || x[3] >= sizeof proposed)
            return -ERANGE;
        if (__arch_copy_from_user(proposed, (void *)x[2], x[3]))
            return -EFAULT;
        proposed[x[3]] = 0;
        if (!*proposed || memchr(proposed, 0, x[3] - 1) || x[4] > 2)
            return -EINVAL;
        char old_label[256];
        if (params[i].label[0])
            strcpy(old_label, params[i].label);
        else if (vfs_current_label(node, old_label) != 0)
            old_label[0] = 0;
        int allowed = 1;
        if (installer) {
#ifdef FL_CORE_IMAGES
            allowed = (regular ? security_ext4_file_relabel : security_ext4_relabel)(guest_domain(), old_label,
                                                                                    proposed, uid != params[i].uid);
#else
            if (security_inode_relabel_fs)
                allowed = security_inode_relabel_fs(guest_domain(), old_label, proposed,
                                                    uid != params[i].uid, vfs_selinux_fs_name(node->path),
                                                    node->mode) == 0;
            else
                allowed = (regular ? security_workspace_file_relabel : security_workspace_relabel)(guest_domain(), old_label,
                                                                                                  proposed, uid != params[i].uid);
#endif
            if (!allowed) {
                installer_label_sample(3, node->mode >> 12, -EACCES);
                return -EACCES;
            }
        } else {
            unsigned euid = 0, egid = 0;
            (void)guest_access_ids(1, &euid, &egid);
            int non_owner = euid != params[i].uid;
            if (non_owner && !guest_fowner_capable())
                return -EPERM; // selinux_inode_setxattr inode_owner_or_capable (CAP_FOWNER)
            if (vfs_param_file_label(node->path)) {
                // Kernel parameter label nodes (IS_PRIVATE-style label binding):
                // policy grants no file relabelto on parameter label types; paramfs
                // binds the inode label directly after owner/capability check.
                allowed = 1;
            } else if (security_inode_relabel_fs) {
                if (!old_label[0])
                    return -EACCES;
                int rrc = security_inode_relabel_fs(guest_domain(), old_label, proposed,
                                                    non_owner, vfs_selinux_fs_name(node->path),
                                                    node->mode);
                allowed = rrc == 0;
            } else if (!old_label[0]) {
                allowed = 0;
            } else if (dir) {
                allowed = security_dir_relabel(guest_domain(), old_label, proposed);
            } else if (regular) {
#ifdef FL_CORE_IMAGES
                allowed = storage_child(node->path)
                              ? security_ext4_file_relabel(guest_domain(), old_label, proposed, non_owner)
                              : security_workspace_file_relabel(guest_domain(), old_label, proposed, non_owner);
#else
                allowed = security_workspace_file_relabel(guest_domain(), old_label, proposed, non_owner);
#endif
            } else if (node->mode >> 12 == 2) {
                allowed = security_chr_relabel && security_chr_relabel(guest_domain(), old_label,
                                proposed, non_owner);
            } else if (node->mode >> 12 == 6) {
                allowed = security_blk_relabel && security_blk_relabel(guest_domain(), old_label,
                                proposed, non_owner);
            } else {
                allowed = 0;
            }
            if (!allowed)
                return -EACCES;
        }
        if (x[4] == 1 && params[i].label[0])
            return -EEXIST;
        if (x[4] == 2 && !params[i].label[0])
            return -ENODATA;
#ifdef FL_CORE_IMAGES
        if (installer) {
            int rc;
            if (!regular) {
                rc = hub_directory_relabel(node->path, params[i].uid, params[i].label, proposed);
            } else if (params[i].private_file || !hub_bundle_path(node->path) || !(node->mode & 4)) {
                rc = hub_private_relabel(params[i].vmo, params[i].label, proposed);
                if (!rc)
                    params[i].private_label = params[i].private_file = 1;
            } else {
                rc = hub_bundle_relabel(node->path, params[i].vmo, params[i].label, proposed);
            }
            installer_label_sample(4, node->mode >> 12, rc);
            if (!rc)
                strcpy(params[i].label, proposed);
            return rc;
        }
#endif
        char previous[sizeof params[i].label];
        strcpy(previous, params[i].label);
        strcpy(params[i].label, proposed);
        int updated = workspace_store(node);
        if (updated) {
            strcpy(params[i].label, previous);
            return updated;
        }
        if (installer)
            installer_label_sample(4, node->mode >> 12, 0);
        specnode_label_sync(node, proposed);
        publish_dir(node);
        return 0;
    }
    if (installer_label_subject())
        installer_label_sample(1, node->mode >> 12, params[i].label[0] ? 0 : -ENODATA);
    char label[256];
    if (vfs_node_selinux_label(node, label) != 0)
        return -ENODATA;
    return vfs_label_value(label, x[2], x[3]);
}

// Rate-limited failure diagnostics for negative FL_SVC samples (paths, names,
// fd targets and whence). Called under the guest gate from file_call only.
static unsigned vfs_trace_budget(uint64_t key, unsigned limit) {
    static struct {
        uint64_t key;
        unsigned count;
    } buckets[256];
    size_t slot = (size_t)((key >> 16) ^ (key * 0x9e3779b97f4a7c15ULL)) & 255;
    if (buckets[slot].key != key) {
        buckets[slot].key = key;
        buckets[slot].count = 0;
    }
    return ++buckets[slot].count <= limit;
}

static void vfs_copy_user_path(char out[512], uint64_t ptr) {
    memset(out, 0, 512);
    if (ptr)
        __arch_copy_from_user(out, (const void *)ptr, 511);
    out[511] = 0;
}

static const char *vfs_fd_desc(unsigned fd, char buf[512], unsigned *mode_out) {
    const struct file *f = fd < MAXFD ? by_fd(fd) : NULL;
    if (mode_out)
        *mode_out = f ? f->mode : 0;
    buf[0] = 0;
    if (f && f->path && f->path[0]) {
        snprintf(buf, 512, "%s", f->path);
        return buf;
    }
    if (f && (f->mode >> 12) == 012 && fd < MAXFD) {
        size_t n = handles[description(fd)].length;
        if (n >= 512)
            n = 511;
        if (n)
            memcpy(buf, handles[description(fd)].address, n);
        buf[n] = 0;
        if (buf[0])
            return buf;
    }
    if (installed_linux_fd(fd))
        strcpy(buf, "<liblinux-fd>");
    else if (!f)
        strcpy(buf, "<fd-null>");
    else
        strcpy(buf, "<anon-fd>");
    return buf;
}

void vfs_io_fail_trace(long nr, const uint64_t *x, long rc, const char *resolved) {
    if (rc >= 0)
        return;
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    char raw[512], fdpath[512], key[128], msg[512], path2[512];

    int is_xattr = (nr >= FL_setxattr && nr <= FL_fgetxattr) ||
                   (nr >= FL_removexattr && nr <= FL_fremovexattr);
    if (is_xattr) {
        int writing = vfs_xattr_write_nr(nr);
        if (rc != -EACCES && rc != -EPERM && rc != -EOPNOTSUPP && rc != -ENOENT &&
            !(rc == -ENODATA && writing))
            return;
        int list = nr == FL_listxattr || nr == FL_llistxattr || nr == FL_flistxattr;
        key[0] = 0;
        if (!list) {
            vfs_copy_user_path(raw, x[1]);
            memcpy(key, raw, sizeof key);
            key[127] = 0;
        }
        int fd_op = nr == FL_fsetxattr || nr == FL_fgetxattr || nr == FL_fremovexattr || nr == FL_flistxattr;
        const char *p = resolved && resolved[0] ? resolved : "";
        if (!fd_op) {
            vfs_copy_user_path(raw, x[0]);
            if (raw[0])
                p = raw;
        } else {
            strcpy(path2, vfs_fd_desc((unsigned)x[0], fdpath, NULL));
            p = path2;
        }
        uint64_t h = (uint64_t)nr * 131u + (uint64_t)rc;
        for (const char *q = p; *q; ++q)
            h = h * 33u + (unsigned char)*q;
        for (const char *q = key; *q; ++q)
            h = h * 33u + (unsigned char)*q;
        if (vfs_trace_budget(h, 16)) {
            snprintf(msg, sizeof msg, "FL_XATTR_FAIL nr=%ld pid=%u uid=%u path=%.150s res=%.80s key=%.40s rc=%ld\n",
                     nr, pid, uid, p, resolved ? resolved : "", list ? "<list>" : key, rc);
            zx_debug_write(msg, strlen(msg));
        }
        return;
    }

    if (nr == FL_write && rc == -ENOSPC) {
        unsigned mode = 0;
        const char *p = vfs_fd_desc((unsigned)x[0], fdpath, &mode);
        if (vfs_trace_budget((uint64_t)x[0] | ((uint64_t)p[0] << 32), 16)) {
            snprintf(msg, sizeof msg, "FL_WRITE_ENOSPC pid=%u uid=%u fd=%llu len=%llu pos=%llu flags=%x mode=%o path=%.150s rc=%ld\n",
                     pid, uid, (unsigned long long)x[0], (unsigned long long)x[2],
                     (unsigned long long)handles[description((unsigned)x[0])].pos,
                     handles[description((unsigned)x[0])].flags, mode, p, rc);
            zx_debug_write(msg, strlen(msg));
        }
        return;
    }

    if (nr == FL_lseek && rc == -EINVAL) {
        unsigned mode = 0;
        const char *p = vfs_fd_desc((unsigned)x[0], fdpath, &mode);
        uint64_t h = ((uint64_t)(unsigned)x[2] << 32) ^ (uint64_t)x[1];
        if (vfs_trace_budget(h, 12)) {
            snprintf(msg, sizeof msg, "FL_LSEEK_INVAL pid=%u fd=%llu off=%lld whence=%llu path=%.140s mode=%o native=%d rc=%ld\n",
                     pid, (unsigned long long)x[0], (long long)(int64_t)x[1],
                     (unsigned long long)x[2], p, mode, installed_linux_fd((int)x[0]), rc);
            zx_debug_write(msg, strlen(msg));
        }
        return;
    }

    if (nr == FL_ioctl && rc < 0) {
        unsigned cmd = (unsigned)x[1];
        if (cmd != 0xab09u && cmd != 0x40a07401u)
            return;
        const char *p = vfs_fd_desc((unsigned)x[0], fdpath, NULL);
        if (vfs_trace_budget(cmd | 0xab000000u, 16)) {
            snprintf(msg, sizeof msg, "FL_IOCTL_FAIL pid=%u uid=%u fd=%llu cmd=%x rc=%ld path=%.170s\n",
                     pid, uid, (unsigned long long)x[0], cmd, rc, p);
            zx_debug_write(msg, strlen(msg));
        }
        return;
    }

    if (nr == FL_epoll_ctl && rc == -EPERM) {
        unsigned mode = 0;
        const char *p = vfs_fd_desc((unsigned)x[2], fdpath, &mode);
        if (vfs_trace_budget(((uint64_t)x[2] << 8) ^ (uint64_t)x[1], 16)) {
            snprintf(msg, sizeof msg, "FL_EPOLL_EPERM pid=%u uid=%u epfd=%llu op=%llu target=%llu tpath=%.130s tmode=%o tnative=%d rc=%ld\n",
                     pid, uid, (unsigned long long)x[0], (unsigned long long)x[1],
                     (unsigned long long)x[2], p, mode, installed_linux_fd((int)x[2]), rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
}

// /dev/bbox ioctl 0xab09: Huawei samples/ldk/vendor/zrhung/zrhung_config.c
// MAX_NEED_LOG_SIZE is 4 KiB. Some libhicollie callers allocate a larger
// scratch buffer, which does not increase the kernel's copyout extent.
long vfs_bbox_stack_ioctl(uintptr_t arg) {
    if (!arg)
        return -EINVAL;
    struct {
        uint32_t magic;
        int32_t tid;
    } hdr;
    if (__arch_copy_from_user(&hdr, (const void *)arg, sizeof hdr))
        return -EFAULT;
    if (hdr.magic != 0x9517u || hdr.tid <= 0)
        return -EFAULT; // zrhung xcollie_get_stack err_val default
    enum { BBOX_LOG_SIZE = 4096 };
    unsigned char *buf = calloc(1, BBOX_LOG_SIZE);
    if (!buf)
        return -ENOMEM;
    int rc = guest_bbox_stack(hdr.tid, (char *)buf, BBOX_LOG_SIZE);
    if (rc) {
        static unsigned failures;
        unsigned n = ++failures;
        if (n <= 8 || !(n & (n - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char msg[96];
            snprintf(msg, sizeof msg, "FL_BBOX_SNAPSHOT pid=%u tid=%d rc=%d n=%u\n",
                     pid, hdr.tid, rc, n);
            zx_debug_write(msg, strlen(msg));
        }
        free(buf);
        return rc;
    }
    long cr = copyout(arg + sizeof hdr, buf, BBOX_LOG_SIZE);
    free(buf);
    return cr < 0 ? -EFAULT : 0;
}
