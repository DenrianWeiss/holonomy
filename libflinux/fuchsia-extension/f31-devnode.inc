// SPDX-License-Identifier: GPL-2.0-only
// Linux special-file mknodat and /dev metadata shared across supervisors.
// Special nodes keep local workspace metadata slots plus a small shared inode
// table in task_table; character/block open binds the real liblinux cdev/bdev
// through file_open_root, and unregistered majors fail at open (-ENXIO), never
// at mknod (-EOPNOTSUPP).
#include <liblinux/caps.h>
#include <liblinux/thread.h>
#include "storage-path.h"
#ifndef MS_RDONLY
#define MS_RDONLY 1
#endif

__attribute__((weak)) int security_inode_initial_label(const char *subject, const char *parent,
                                                       const char *name, unsigned mode,
                                                       char *label, size_t capacity) {
    (void)subject; (void)parent; (void)name; (void)mode; (void)label; (void)capacity;
    return -13;
}

static char devtmpfs_targets[8][512] = {"/dev"};
static unsigned devtmpfs_target_count = 1;
static unsigned devtmpfs_mount_flags[8];

static struct fl_extra_state spec_fallback_extra;
static int spec_spin_acquire(uint32_t *lock) {
    for (unsigned i = 0; i < 1000000; ++i) {
        uint32_t expected = 0;
        if (__atomic_compare_exchange_n(lock, &expected, 1, 1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return 1;
#if defined(__x86_64__) || defined(__i386__)
        __asm__ volatile("pause");
#else
        __asm__ volatile("yield");
#endif
    }
    return 0;
}
static void spec_spin_release(uint32_t *lock) {
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}
static struct fl_extra_state *spec_shared_state(void) {
#if defined(FL_CORE_IMAGES)
    extern struct task_table *tasks;
    if (tasks)
        return &tasks->extra;
#endif
    return &spec_fallback_extra;
}

static int spec_find_rec(const char *path, struct fl_spec_dev_rec *out) {
    if (!path || !out)
        return 0;
    struct fl_extra_state *st = spec_shared_state();
    if (!atomic_load_explicit(&st->spec_live_count, memory_order_acquire))
        return 0;
    int non_dev = strncmp(path, "/dev/", 5) != 0;
    if (non_dev && !atomic_load_explicit(&st->spec_non_dev_count, memory_order_acquire))
        return 0;
    if (!spec_spin_acquire(&st->spec_lock))
        return 0;
    int found = 0;
    for (unsigned i = 0; i < FL_SPEC_DEV_SHARED_MAX; ++i) {
        if (st->spec_dev[i].live && !strcmp(st->spec_dev[i].path, path)) {
            memcpy(out, &st->spec_dev[i], sizeof *out);
            found = 1;
            break;
        }
    }
    spec_spin_release(&st->spec_lock);
    return found;
}

static int __attribute__((unused)) spec_node_fd_meta(long fd, uint64_t st[16]) {
    (void)fd;
    if (!st)
        return 0;
    struct fl_extra_state *s = spec_shared_state();
    if (!spec_spin_acquire(&s->spec_lock))
        return 0;
    int found = 0;
    unsigned want_type = (unsigned)(st[2] & 0170000u);
    for (unsigned i = 0; i < FL_SPEC_DEV_SHARED_MAX; ++i) {
        if (s->spec_dev[i].live && s->spec_dev[i].rdev == (unsigned)st[4] &&
            (s->spec_dev[i].mode & 0170000u) == want_type) {
            st[1] = s->spec_dev[i].ino;
            st[2] = s->spec_dev[i].mode | (1UL << 32);
            st[3] = s->spec_dev[i].uid | ((uint64_t)s->spec_dev[i].gid << 32);
            found = 1;
            break;
        }
    }
    spec_spin_release(&s->spec_lock);
    return found;
}

static void specnode_label_sync(const struct file *f, const char *label) {
    if (!f || !f->path || !label)
        return;
    struct fl_extra_state *st = spec_shared_state();
    if (!spec_spin_acquire(&st->spec_lock))
        return;
    for (unsigned i = 0; i < FL_SPEC_DEV_SHARED_MAX; ++i)
        if (st->spec_dev[i].live && !strcmp(st->spec_dev[i].path, f->path)) {
            snprintf(st->spec_dev[i].label, sizeof st->spec_dev[i].label, "%s", label);
            break;
        }
    spec_spin_release(&st->spec_lock);
}

static struct file *specnode_install_local(const struct fl_spec_dev_rec *rec) {
    if (!rec || !rec->path[0])
        return NULL;
    struct file *f = workspace(rec->path, 0);
    if (f) {
        int i = param_index(f);
        if (i >= 0 && params[i].specnode) {
            f->mode = rec->mode;
            params[i].uid = rec->uid;
            params[i].gid = rec->gid;
            if (rec->label[0]) {
                memcpy(params[i].label, rec->label, sizeof params[i].label);
                params[i].label[sizeof params[i].label - 1] = 0;
            }
            return f;
        }
        return NULL;
    }
    int rc = 0;
    f = workspace_result(rec->path, 1, &rc);
    if (!f)
        return NULL;
    int idx = param_index(f);
    if (idx < 0)
        return NULL;
    f->mode = rec->mode;
    params[idx].uid = rec->uid;
    params[idx].gid = rec->gid;
    params[idx].fifo = 0;
    params[idx].specnode = 1;
    memcpy(params[idx].label, rec->label, sizeof params[idx].label);
    params[idx].label[sizeof params[idx].label - 1] = 0;
    workspace_size(f, 0);
    return f;
}

static struct file *specnode_import(const char *path) {
    if (!path || path[0] != '/')
        return NULL;
    struct file *existing = workspace(path, 0);
    if (existing) {
        int idx = param_index(existing);
        return idx >= 0 && params[idx].specnode ? existing : NULL;
    }
    struct fl_spec_dev_rec rec;
    return spec_find_rec(path, &rec) ? specnode_install_local(&rec) : NULL;
}

static void specnode_import_children(const char *dir) {
    if (!dir || (strcmp(dir, "/dev") && strncmp(dir, "/dev/", 5)))
        return;
    size_t n = strlen(dir);
    unsigned ids[FL_SPEC_DEV_SHARED_MAX];
    struct fl_extra_state *st = spec_shared_state();
    if (!atomic_load_explicit(&st->spec_live_count, memory_order_acquire))
        return;
    if (!spec_spin_acquire(&st->spec_lock))
        return;
    unsigned count = 0;
    for (unsigned i = 0; i < FL_SPEC_DEV_SHARED_MAX; ++i) {
        const char *p = st->spec_dev[i].path;
        if (st->spec_dev[i].live && !strncmp(p, dir, n) && (n == 1 || p[n] == '/') &&
            p[n + 1] && !strchr(p + n + 1, '/'))
            ids[count++] = i;
    }
    spec_spin_release(&st->spec_lock);
    for (unsigned k = 0; k < count; ++k) {
        struct fl_spec_dev_rec one;
        if (!spec_spin_acquire(&st->spec_lock))
            return;
        unsigned idx = ids[k];
        int ok = idx < FL_SPEC_DEV_SHARED_MAX && st->spec_dev[idx].live;
        if (ok)
            memcpy(&one, &st->spec_dev[idx], sizeof one);
        spec_spin_release(&st->spec_lock);
        if (ok) {
            const char *slash = strrchr(one.path, '/');
            size_t dn = slash ? (size_t)(slash - one.path) : 0;
            if (n == 1) {
                if (dn == 1 && one.path[0] == '/' && one.path[1] != '/')
                    (void)specnode_install_local(&one);
            } else if (dn == n && !memcmp(one.path, dir, n) && !strchr(slash + 1, '/'))
                (void)specnode_install_local(&one);
        }
    }
}

static void spec_remove_record(const char *path) {
    struct fl_extra_state *st = spec_shared_state();
    if (!atomic_load_explicit(&st->spec_live_count, memory_order_acquire))
        return;
    if (!spec_spin_acquire(&st->spec_lock))
        return;
    for (unsigned i = 0; i < FL_SPEC_DEV_SHARED_MAX; ++i)
        if (st->spec_dev[i].live && !strcmp(st->spec_dev[i].path, path)) {
            st->spec_dev[i].live = 0;
            st->spec_dev[i].path[0] = 0;
            atomic_fetch_sub_explicit(&st->spec_live_count, 1, memory_order_relaxed);
            if (strncmp(path, "/dev/", 5))
                atomic_fetch_sub_explicit(&st->spec_non_dev_count, 1, memory_order_relaxed);
            break;
        }
    spec_spin_release(&st->spec_lock);
}

static void specnode_meta_post(long nr, uint64_t *x, const char *mkey) {
    (void)x;
    if (!mkey || !*mkey)
        return;
    if (nr == FL_unlinkat) {
        spec_remove_record(mkey);
        return;
    }
    if (nr != FL_fchmodat && nr != FL_fchmodat2 && nr != FL_fchownat)
        return;
    struct file *f = workspace(mkey, 0);
    int idx = f ? param_index(f) : -1;
    if (idx < 0 || !params[idx].specnode)
        return;
    struct fl_extra_state *st = spec_shared_state();
    if (!spec_spin_acquire(&st->spec_lock))
        return;
    for (unsigned i = 0; i < FL_SPEC_DEV_SHARED_MAX; ++i)
        if (st->spec_dev[i].live && !strcmp(st->spec_dev[i].path, mkey)) {
            st->spec_dev[i].mode = f->mode;
            st->spec_dev[i].uid = params[idx].uid;
            st->spec_dev[i].gid = params[idx].gid;
            break;
        }
    spec_spin_release(&st->spec_lock);
}

static long spec_regular_mknod(const char *path, unsigned mode, const struct file *dir) {
    if (lookup_link(path) || lookup(path) || workspace(path, 0))
        return -EEXIST;
    int rc = 0;
    struct file *f = workspace_result(path, 1, &rc);
    if (!f)
        return rc ? rc : -ENOSPC;
    int idx = param_index(f);
    f->mode = 0100000u | guest_creation_mode(mode & 07777u);
    params[idx].specnode = 0;
    if (idx >= 0) {
        int di = param_index(dir);
        if (di >= 0 && params[di].label[0])
            memcpy(params[idx].label, params[di].label, sizeof params[idx].label);
    }
    workspace_size(f, 0);
    if ((rc = workspace_created(f)))
        return rc;
    share_wsfile(f);
    notify_change(f, I_CREATE, 0);
    return 0;
}

// Parent write permission on a writable devtmpfs/overlay directory. Unlike
// access_node(W_OK), an immutable ROM directory inode without a workspace VMO
// backing (/dev from the rootfs index) is NOT itself a read-only mount: only a
// genuinely read-only mount (MS_RDONLY devtmpfs or a non-devtmpfs path outside
// writable trees, already filtered by the caller) rejects with EROFS. DAC and
// ancestor search permissions are still enforced via access_mode.
static int spec_parent_dir_access(const char *parent, const struct file *dir) {
    if (!dir)
        return -ENOENT;
    if ((dir->mode >> 12) != 4)
        return -ENOTDIR;
    for (unsigned i = 0; i < devtmpfs_target_count && i < 8; ++i) {
        size_t n = strlen(devtmpfs_targets[i]);
        if (!strncmp(parent, devtmpfs_targets[i], n) && (!parent[n] || parent[n] == '/') &&
            (devtmpfs_mount_flags[i] & MS_RDONLY))
            return -EROFS;
    }
    char name[512];
    size_t len = strlen(parent);
    if (len >= sizeof name)
        return -ENAMETOOLONG;
    memcpy(name, parent, len + 1);
    for (char *p = name + 1; (p = strchr(p, '/')); ++p) {
        *p = 0;
        const struct file *anc = workspace(name, 0);
        if (!anc)
            anc = lookup(name);
        *p = '/';
        if (!anc)
            continue;
        if ((anc->mode >> 12) != 4)
            return -ENOTDIR;
        if (access_mode(anc, 1, 0x200))
            return -EACCES;
    }
    return access_mode(dir, 2, 0x200);
}

static long spec_mknodat_node(const char *path, unsigned mode, uint64_t dev_arg) {
    unsigned type = mode & 0170000u;
    if (type == 0010000u)
        return -ENOSYS; // handled by fifo_mknod
    if (!path || path[0] != '/' || strlen(path) <= 1 || strlen(path) >= 512)
        return -EINVAL;
    if (lookup_link(path) || lookup(path) || workspace(path, 0))
        return -EEXIST;
    struct fl_spec_dev_rec existing;
    if (spec_find_rec(path, &existing))
        return -EEXIST;
    if (type == 0040000u)
        return -EPERM;
    if (type && type != 0020000u && type != 0060000u && type != 0100000u && type != 0140000u)
        return -EINVAL;
    if (!strncmp(path, "/dev/__parameters__/", 20) ||
        (strncmp(path, "/dev/", 5) && !storage_child(path) && strncmp(path, "/tmp/", 5) &&
         !general_tmpfs_child(path)))
        return -EROFS;

    char parent[512];
    strcpy(parent, path);
    char *slash = strrchr(parent, '/');
    if (slash == parent)
        parent[1] = 0;
    else if (slash)
        *slash = 0;
    else
        return -ENOENT;
    const struct file *dir = workspace(parent, 0);
    if (!dir)
        dir = lookup(parent);
    if (!dir && storage_tree(parent))
        dir = import_dir(parent);
    if (!dir)
        return -ENOENT;
    int prc = spec_parent_dir_access(parent, dir);
    if (prc)
        return prc;

    if (type == 0020000u || type == 0060000u) {
        unsigned euid = 0, egid = 0;
        uint64_t caps = guest_access_ids(1, &euid, &egid);
        if (!(caps & (1ULL << 27)))
            return -EPERM; // CAP_MKNOD
        unsigned long long mac = 0;
        if (!security_cap_mask(guest_domain(), &mac) && !(mac & (1ULL << 27)))
            return -EPERM;
    }
    if (type == 0 || type == 0100000u)
        return spec_regular_mknod(path, mode, dir);

    struct fl_spec_dev_rec rec;
    memset(&rec, 0, sizeof rec);
    rec.mode = type | guest_creation_mode(mode & 07777u);
    if (type == 0020000u || type == 0060000u) {
        uint32_t d = (uint32_t)dev_arg;
        unsigned major = (d >> 8) & 0xfff, minor = (d & 0xffu) | ((d >> 12) & 0xfff00u);
        rec.rdev = (major << 8) | (minor & 0xffu) | ((minor & 0xfff00u) << 12);
    }
    unsigned pid_unused;
    guest_ids(&pid_unused, &rec.uid, &rec.gid);
    int di = param_index(dir);
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    // Linux selinux_inode_init_security: creator transition on parent SID for
    // chr_file/blk_file (plus filename transition), not a parent-label copy.
    int labeled = security_inode_initial_label &&
        security_inode_initial_label(guest_domain(), di >= 0 ? params[di].label : NULL,
                                     base, rec.mode, rec.label, sizeof rec.label) == 0;
    if (!labeled && di >= 0 && params[di].label[0]) {
        memcpy(rec.label, params[di].label, sizeof rec.label);
        rec.label[sizeof rec.label - 1] = 0;
    }
    strcpy(rec.path, path);

    struct fl_extra_state *st = spec_shared_state();
    if (!spec_spin_acquire(&st->spec_lock))
        return -EBUSY;
    int slot = -1;
    for (unsigned i = 0; i < FL_SPEC_DEV_SHARED_MAX; ++i) {
        if (st->spec_dev[i].live && !strcmp(st->spec_dev[i].path, path)) {
            spec_spin_release(&st->spec_lock);
            return -EEXIST;
        }
        if (!st->spec_dev[i].live && slot < 0)
            slot = (int)i;
    }
    if (slot < 0) {
        spec_spin_release(&st->spec_lock);
        return -ENOSPC;
    }
    if (st->spec_ino_seed < 0x4f000000u)
        st->spec_ino_seed = 0x4f000000u;
    rec.ino = ++st->spec_ino_seed;
    memcpy(&st->spec_dev[slot], &rec, sizeof rec);
    atomic_store_explicit(&st->spec_dev[slot].live, 1, memory_order_release);
    atomic_fetch_add_explicit(&st->spec_live_count, 1, memory_order_relaxed);
    if (strncmp(path, "/dev/", 5))
        atomic_fetch_add_explicit(&st->spec_non_dev_count, 1, memory_order_relaxed);
    spec_spin_release(&st->spec_lock);

    struct file *f = specnode_install_local(&rec);
    if (!f) {
        spec_remove_record(path);
        return -ENOSPC;
    }
    notify_change(f, I_CREATE, 0);
    return 0;
}

// Open a generic special node through liblinux's own VFS so chrdev_open/blkdev
// resolves the real cdev/bdev in liblinux's registry. Runs outside the guest
// gate because kernel VFS helpers acquire their own locks.
static long spec_special_open(const struct file *file, uint64_t *x) {
    uint32_t flags = (uint32_t)x[2];
    if ((flags & 3u) == 3u)
        return -EINVAL;
    if (flags & 0x10000u) // O_DIRECTORY
        return -ENOTDIR;
    unsigned want = (flags & 3u) == 0 ? 4 : (flags & 3u) == 1 ? 2 : 6;
    int arc = access_mode(file, want, 0x200);
    if (arc)
        return arc;

    struct fl_spec_dev_rec sr;
    if (!spec_find_rec(file->path, &sr))
        return -ENXIO;
    if ((file->mode & 0170000u) == 0140000u)
        return -ENXIO; // Linux open() on a pathname socket inode
    if (!ensure_native_char_ops())
        return -ENXIO;
    struct fl_kvfs_api *k = native_kvfs_get();
    if (!k || !k->init_mkdir || !k->init_mknod || !k->file_open_root || !k->__fput_sync)
        return -ENXIO;

    struct { void *mnt, *dentry; } root_unused = {0};
    (void)root_unused;
    void *task = liblinux_pal_thread_get_my_data();
    void *fs = task ? *(void **)((char *)task + 0x720) : NULL; // task_struct.fs
    void *root = (char *)(fs ? fs : k->init_fs) + 0x18;        // fs_struct.root (path)

    char leaf[128], abspath[160];
    snprintf(leaf, sizeof leaf, "fl-dev/.n%x", sr.rdev);
    snprintf(abspath, sizeof abspath, "/%s", leaf);
    unsigned kflags = (guest_open_flags(flags) & ~(0x40u | 0x80u | 0x200u | 0x4000u | 0x400000u)) | 0;
    unsigned type_bits = (sr.mode & 0060000u) == 0060000u ? 0060000u : 0020000u;

    // Reserve a free descriptor index before dropping the gate is not enough
    // (another thread may claim it); open the filp first and allocate on return.
    unlock_guest();
    unsigned long long capmask = (1ULL << 21) | (1ULL << 27);
    (void)fl_caps_domain(1, capmask);
    int caps_in = !fl_caps_enter(1, capmask);
    int mrc = k->init_mkdir("/fl-dev", 0700);
    long open_rc = 0;
    void *filp = NULL;
    if (mrc && mrc != -17)
        open_rc = mrc;
    else {
        int nrc = k->init_mknod(abspath, (unsigned short)(type_bits | 0600u), sr.rdev);
        if (nrc && nrc != -17)
            open_rc = nrc;
        else
            filp = k->file_open_root(root, leaf, (int)kflags, 0600);
    }
    if (caps_in)
        fl_caps_leave();
    lock_guest();

    if (open_rc)
        return open_rc;
    long ferr = !filp ? -ENXIO : ((uintptr_t)filp >= (uintptr_t)-4095 ? (long)(intptr_t)filp : 0);
    if (ferr)
        return ferr;

    for (int i = fd_find(3, 0), end = (int)guest_nofile_limit(); i < end; i++)
        if (!handles[i].file) {
            handles[i].cloexec = !!(flags & 0x80000u);
            handles[i].flags = flags & 0x37fc03u;
            handles[i].mode = sr.mode & 07777u;
            handles[i].uid = sr.uid;
            handles[i].gid = sr.gid;
            handles[i].pos = 0;
            handles[i].linux_file = filp;
            fd_set_file((unsigned)i, &linux_slot);
            return i;
        }
    k->__fput_sync(filp);
    return -EMFILE;
}

static int devtmpfs_view_contains(const char *path) {
    if (!path || !*path)
        return 0;
    for (unsigned i = 0; i < devtmpfs_target_count && i < 8; ++i) {
        size_t n = strlen(devtmpfs_targets[i]);
        if (!strncmp(path, devtmpfs_targets[i], n) && (!path[n] || path[n] == '/'))
            return 1;
    }
    return 0;
}

static long mount_devtmpfs_view(const char *path, unsigned long mount_flags) {
    if (!guest_mount_capable() || *fs_view->root)
        return -EPERM;
    const struct file *dir = lookup(path);
    if (!dir)
        dir = workspace(path, 0);
    if (!dir)
        return -ENOENT;
    if ((dir->mode >> 12) != 4)
        return -ENOTDIR;
    for (unsigned i = 0; i < devtmpfs_target_count && i < 8; ++i)
        if (!strcmp(devtmpfs_targets[i], path)) {
            devtmpfs_mount_flags[i] = (unsigned)mount_flags;
            return 0;
        }
    if (devtmpfs_target_count < 8) {
        devtmpfs_mount_flags[devtmpfs_target_count] = (unsigned)mount_flags;
        snprintf(devtmpfs_targets[devtmpfs_target_count], sizeof devtmpfs_targets[0], "%s", path);
        ++devtmpfs_target_count;
    }
    return 0;
}
