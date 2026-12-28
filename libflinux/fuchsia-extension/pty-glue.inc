// SPDX-License-Identifier: GPL-2.0-only
// Runner glue for pty-core.c. #include into fuchsia-extension/files.c after
// proc-mounts.inc / events.inc (needs handles, fd_find, fd_set_file, description,
// copyout, getpath, by_fd, close_fd and struct fl_poll_source).
// Per-open heap struct starts with struct file node. node.data points to the unique
// pty_glue_marker (never pm_marker), so dup aliases sharing node share open state.
// pty_close frees the heap struct only when no other FOR_OPEN_FD entry references
// node. Core pair queues live in a per-pair Zircon VMO; all fds on one pair side
// duplicate handles of the pair's shared Zircon event object for poll/epoll.
#pragma once
#include "pty-core.h"
#include <liblinux/poll.h>
#include <liblinux/terminal.h>

// Exported by zircon-pal/thread.c (also declared in liblinux/pal.h).
void liblinux_pal_process_signal(int sid, int sig);

struct pty_vmo_map {
    struct pty_vmo_map *next;
    zx_handle_t vmo;
    zx_handle_t ev[2];
    zx_koid_t koid;
    struct pty_pair *pair;
    uintptr_t base;
    unsigned refs; // open descriptions + transient syscall pins
};

struct pty_glue_open {
    struct file node; // must be first: container_of == cast
    unsigned magic;
    unsigned closed;
    int kind; // 0 master char, 1 slave char, 2 devpts directory
    unsigned open_flags;
    struct pty_handle h;
    struct pty_vmo_map *map;
    unsigned st_uid, st_gid, st_mode;
    uint64_t st_ino, st_rdev;
    char pathbuf[PTY_PATH_LEN];
};

struct pty_export_desc {
    uint32_t magic, kind, side, flags, cloexec;
    uint64_t pos;
    char path[PTY_PATH_LEN];
};

long pty_path(const char *path, long nr, uint64_t *x);
long pty_fd(const struct file *file, int fd, long nr, uint64_t *x);
void pty_close(int fd, const struct file *file);
int pty_poll(int fd, struct fl_pollfd *p, struct fl_poll_source *s);
int pty_node_is(const struct file *file);
int pty_mount_devpts(const char *target, unsigned long flags, const char *options);
int pty_umount_devpts(const char *target);
int pty_is_devpts_mount(const char *target);
int pty_is_devpts_path(const char *path);
long pty_statfs_path(const char *path, uint64_t out_ptr);
void pty_close_all(void);
int pty_fork_snapshot(zx_handle_t channel, unsigned *count_out);
int pty_fork_inherit(zx_handle_t channel, unsigned count);
int pty_export_fd(int fd, struct pty_export_desc *out, zx_handle_t parts[3], unsigned *nparts);
int pty_import_fd(const struct pty_export_desc *in, zx_handle_t parts[3], unsigned nparts, int *fd_out);

#define PTY_GLUE_OPEN_MAGIC 0x504c5955u
#define PTY_EXPORT_MAGIC 0x50545945u
#define PTY_FORK_MAGIC 0x50545946u

enum {
    PTY_ZX_SIG_READ = ZX_USER_SIGNAL_0,
    PTY_ZX_SIG_WRITE = ZX_USER_SIGNAL_1,
    PTY_ZX_SIG_HUP = ZX_USER_SIGNAL_2,
    PTY_ZX_SIG_ERR = ZX_USER_SIGNAL_3,
    PTY_ZX_SIG_PRI = ZX_USER_SIGNAL_4,
    PTY_ZX_SIG_ALL = ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1 | ZX_USER_SIGNAL_2 |
                     ZX_USER_SIGNAL_3 | ZX_USER_SIGNAL_4,
    PTY_LINUX_O_PATH = 0x200000,
    PTY_LINUX_O_NONBLOCK = 0x800,
    PTY_LINUX_O_CLOEXEC = 0x80000,
    PTY_LINUX_O_DIRECTORY = 0x10000,
    PTY_LINUX_O_NOCTTY = 0x100
};

static const unsigned char pty_glue_marker;
static struct pty_core pty_g_core;
static struct pty_vmo_map *pty_g_maps;
static int pty_g_ready;

static uint64_t pty_g_now(void *ctx) {
    (void)ctx;
    return (uint64_t)zx_clock_get_monotonic();
}
static uint32_t pty_zx_signals_for(unsigned r) {
    uint32_t s = 0;
    if (r & (PTY_POLLIN | PTY_POLLRDNORM))
        s |= PTY_ZX_SIG_READ;
    if (r & PTY_POLLOUT)
        s |= PTY_ZX_SIG_WRITE;
    if (r & (PTY_POLLHUP | PTY_POLLNVAL))
        s |= PTY_ZX_SIG_HUP;
    if (r & PTY_POLLERR)
        s |= PTY_ZX_SIG_ERR;
    if (r & PTY_POLLPRI)
        s |= PTY_ZX_SIG_PRI;
    return s;
}
static void pty_g_signal_pair_events(struct pty_pair *pair) {
    uint32_t seq1, seq2;
    do {
        seq1 = atomic_load_explicit(&pair->ready_seq, memory_order_acquire);
        uint32_t zm = pty_zx_signals_for(atomic_load_explicit(&pair->ready_bits[0], memory_order_relaxed));
        uint32_t zs = pty_zx_signals_for(atomic_load_explicit(&pair->ready_bits[1], memory_order_relaxed));
        FOR_OPEN_FD(unsigned, i, 0) {
            if (!pty_node_is(handles[i].file) || !handles[i].event)
                continue;
            struct pty_glue_open *o = (struct pty_glue_open *)(uintptr_t)handles[i].file;
            if (o->magic != PTY_GLUE_OPEN_MAGIC || o->closed || o->kind > 1 || o->h.pair != pair)
                continue;
            zx_object_signal(handles[i].event, PTY_ZX_SIG_ALL, o->h.side == PTY_SIDE_MASTER ? zm : zs);
        }
        seq2 = atomic_load_explicit(&pair->ready_seq, memory_order_acquire);
    } while (seq1 != seq2);
}
static void pty_g_notify(void *ctx, struct pty_pair *pair) {
    (void)ctx;
    pty_g_signal_pair_events(pair);
}
static void pty_g_signal_group(void *ctx, int pgid, int sig) {
    (void)ctx;
    if (pgid > 0 && sig > 0)
        liblinux_pal_process_signal(pgid, sig);
}

static void pty_g_ensure_init(void) {
    if (pty_g_ready)
        return;
    struct pty_core_ops ops = {pty_g_notify, pty_g_signal_group, pty_g_now};
    pty_core_init(&pty_g_core, &ops, NULL);
    pty_g_ready = 1;
}

int pty_node_is(const struct file *file) {
    return file && file->data == &pty_glue_marker;
}

static struct pty_glue_open *pty_g_open_from_file(const struct file *file) {
    if (!pty_node_is(file))
        return NULL;
    struct pty_glue_open *o = (struct pty_glue_open *)(uintptr_t)file;
    return o->magic == PTY_GLUE_OPEN_MAGIC ? o : NULL;
}

static int pty_g_vmo_koid(zx_handle_t vmo, zx_koid_t *koid) {
    zx_info_handle_basic_t bi;
    if (zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &bi, sizeof bi, NULL, NULL) || bi.type != ZX_OBJ_TYPE_VMO)
        return -1;
    *koid = bi.koid;
    return 0;
}

// Returns a map with +1 caller-owned reference (reusing or mapping VMO).
// Consumes vmo_h and ev0/ev1 handles (closing extras on reuse, closing all on error).
static int pty_g_map_get(zx_handle_t vmo_h, zx_handle_t ev0, zx_handle_t ev1,
                         struct pty_vmo_map **out) {
    *out = NULL;
    zx_koid_t koid = 0;
    if (!vmo_h || pty_g_vmo_koid(vmo_h, &koid)) {
        if (vmo_h) zx_handle_close(vmo_h);
        if (ev0) zx_handle_close(ev0);
        if (ev1) zx_handle_close(ev1);
        return -PTY_EINVAL;
    }
    for (struct pty_vmo_map *m = pty_g_maps; m; m = m->next) {
        if (m->koid == koid) {
            zx_handle_close(vmo_h);
            if (ev0) zx_handle_close(ev0);
            if (ev1) zx_handle_close(ev1);
            m->refs++;
            *out = m;
            return 0;
        }
    }
    uintptr_t base = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0,
                    vmo_h, 0, PTY_PAIR_VMO_BYTES, &base)) {
        zx_handle_close(vmo_h);
        if (ev0) zx_handle_close(ev0);
        if (ev1) zx_handle_close(ev1);
        return -PTY_ENOMEM;
    }
    struct pty_vmo_map *m = calloc(1, sizeof *m);
    if (!m) {
        zx_vmar_unmap(zx_vmar_root_self(), base, PTY_PAIR_VMO_BYTES);
        zx_handle_close(vmo_h);
        if (ev0) zx_handle_close(ev0);
        if (ev1) zx_handle_close(ev1);
        return -PTY_ENOMEM;
    }
    m->vmo = vmo_h;
    m->ev[0] = ev0;
    m->ev[1] = ev1;
    m->koid = koid;
    m->base = base;
    m->pair = (struct pty_pair *)base;
    m->refs = 1;
    m->next = pty_g_maps;
    pty_g_maps = m;
    *out = m;
    return 0;
}
static void pty_g_map_ref(struct pty_vmo_map *m) {
    if (m)
        m->refs++;
}
static void pty_g_map_unref(struct pty_vmo_map *m) {
    if (!m)
        return;
    if (m->refs > 0)
        m->refs--;
    if (m->refs)
        return;
    pty_core_detach_pair(&pty_g_core, m->pair);
    struct pty_vmo_map **link = &pty_g_maps;
    while (*link != m)
        link = &(*link)->next;
    *link = m->next;
    if (m->base)
        zx_vmar_unmap(zx_vmar_root_self(), m->base, PTY_PAIR_VMO_BYTES);
    if (m->vmo) zx_handle_close(m->vmo);
    if (m->ev[0]) zx_handle_close(m->ev[0]);
    if (m->ev[1]) zx_handle_close(m->ev[1]);
    free(m);
}
static struct pty_vmo_map *pty_g_map_by_pair(const struct pty_pair *p) {
    for (struct pty_vmo_map *m = pty_g_maps; m; m = m->next)
        if (m->pair == p)
            return m;
    return NULL;
}

static int pty_g_find_fd(void) {
    int fd = (int)fd_find(3, 0);
    if (fd >= MAXFD || (unsigned)fd >= guest_nofile_limit())
        return -PTY_EMFILE;
    return fd;
}

static void pty_g_fill_stat(uint64_t st[16], unsigned mode, uint64_t ino, uint64_t rdev,
                            unsigned uid, unsigned gid) {
    memset(st, 0, 16 * sizeof st[0]);
    unsigned nlink = ((mode >> 12) == 4) ? 2u : 1u;
    st[0] = 0x1cd1; // st_dev
    st[1] = ino;
    st[2] = mode | ((uint64_t)nlink << 32); // st_mode | st_nlink
    st[3] = uid | ((uint64_t)gid << 32);
    st[4] = rdev; // st_rdev
    st[6] = 0; // st_size
    st[7] = 1024; // st_blksize (devpts block size 1024)
    st[8] = 0; // st_blocks
}

static int pty_g_dac(unsigned mode, unsigned uid, unsigned gid, unsigned want) {
    if (!want)
        return 0;
    unsigned pid = 0, cu = 0, cg = 0;
    guest_ids(&pid, &cu, &cg);
    (void)pid;
    unsigned shift = 6;
    if (cu == uid)
        shift = 6;
    else if (cu == gid || guest_supplementary_group(gid))
        shift = 3;
    unsigned bits = (mode >> shift) & 7u;
    return (bits & want) == want ? 0 : -PTY_EACCES;
}

static void pty_g_set_node_meta(struct pty_glue_open *o) {
    if (o->kind == 2) {
        o->st_mode = 0040755;
        o->st_ino = 1;
        o->st_rdev = 0;
        o->st_uid = 0;
        o->st_gid = 0;
    } else if (o->kind == 0) {
        o->st_mode = 0020000u | (o->st_mode & 0777u);
        o->st_ino = 2;
        o->st_rdev = pty_ptmx_rdev();
    } else {
        o->st_mode = 0020000u | (o->st_mode & 0777u);
        o->st_ino = o->h.pair->index + 3u;
        o->st_rdev = pty_slave_rdev(o->h.pair->index);
    }
}

static void pty_g_init_node(struct pty_glue_open *o, int kind, const char *path) {
    memset(o, 0, sizeof *o);
    o->magic = PTY_GLUE_OPEN_MAGIC;
    o->kind = kind;
    size_t n = strlen(path);
    if (n >= sizeof o->pathbuf)
        n = sizeof o->pathbuf - 1;
    memcpy(o->pathbuf, path, n);
    o->pathbuf[n] = 0;
    o->node.path = o->pathbuf;
    o->node.data = &pty_glue_marker;
    o->node.mode = kind == 2 ? 0040755u : 0020620u;
}

// Install an already-prepared char open description on fd. Takes ownership of o on
// failure (closes core ref + map ref); on success ownership belongs to the fd(s).
static long pty_g_install_char_fd(struct pty_glue_open *o, unsigned flags, int min_fd) {
    int fd = (int)fd_find((unsigned)min_fd, 0);
    if (fd >= MAXFD || (unsigned)fd >= guest_nofile_limit()) {
        pty_core_close(&pty_g_core, &o->h);
        pty_g_map_unref(o->map);
        free(o);
        return -PTY_EMFILE;
    }
    zx_handle_t ev = 0;
    if (zx_handle_duplicate(o->map->ev[o->h.side == PTY_SIDE_MASTER ? 0 : 1],
                            ZX_RIGHT_SAME_RIGHTS, &ev)) {
        pty_core_close(&pty_g_core, &o->h);
        pty_g_map_unref(o->map);
        free(o);
        return -PTY_ENOMEM;
    }
    handles[fd].event = ev;
    o->open_flags = flags;
    o->node.mode = o->st_mode;
    fd_set_file(fd, &o->node);
    handles[fd].flags = flags & (3 | 0x800);
    handles[fd].cloexec = !!(flags & 0x80000);
    handles[fd].pos = 0;
    uint32_t zs = pty_zx_signals_for(pty_core_poll(&o->h));
    zx_object_signal(ev, PTY_ZX_SIG_ALL, zs);
    return fd;
}

static long pty_g_open_ptmx(const char *path, const struct pty_devpts_mount *mnt, unsigned flags) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    (void)pid;
    unsigned sgid = mnt->setgid ? mnt->gid : gid;
    unsigned suid = mnt->setuid ? mnt->uid : uid;

    zx_handle_t vmo = 0, ev0 = 0, ev1 = 0;
    if (zx_vmo_create(PTY_PAIR_VMO_BYTES, 0, &vmo))
        return -PTY_ENOMEM;
    if (zx_event_create(0, &ev0)) {
        zx_handle_close(vmo);
        return -PTY_ENOMEM;
    }
    if (zx_event_create(0, &ev1)) {
        zx_handle_close(vmo);
        zx_handle_close(ev0);
        return -PTY_ENOMEM;
    }
    struct pty_vmo_map *map = NULL;
    int rc = pty_g_map_get(vmo, ev0, ev1, &map); // consumes handles
    if (rc)
        return rc;
    // map_get gave us one reference; o will own it on success.
    struct pty_handle mh;
    rc = pty_core_create_pair(&pty_g_core, map->pair, mnt->instance_id, mnt->mode, suid, sgid, &mh);
    if (rc) {
        pty_g_map_unref(map);
        pty_g_map_unref(map);
        return rc;
    }
    struct pty_glue_open *o = malloc(sizeof *o);
    if (!o) {
        pty_core_close(&pty_g_core, &mh);
        pty_g_map_unref(map);
        return -PTY_ENOMEM;
    }
    pty_g_init_node(o, 0, path);
    o->h = mh;
    o->map = map; // o owns the single map ref from map_get
    o->st_mode = mnt->ptmxmode;
    o->st_uid = suid;
    o->st_gid = sgid;
    pty_g_set_node_meta(o);
    return pty_g_install_char_fd(o, flags, 3);
}

static void pty_g_try_open_ctty(struct pty_glue_open *o, unsigned fd_flags) {
    if ((fd_flags & PTY_LINUX_O_NOCTTY) || o->kind != 1 || !o->h.pair)
        return;
    int sid = liblinux_pal_get_sid();
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    (void)uid;
    (void)gid;
    if (sid <= 0 || sid != (int)pid || o->h.pair->session_sid)
        return;
    struct tty_info ti;
    memset(&ti, 0, sizeof ti);
    ti.tty_dev_no = (unsigned)o->st_rdev;
    ti.tty_name = o->pathbuf;
    ti.f_mode = ((fd_flags & 3) == 1) ? 2u : 1u; // FMODE_READ bit
    int rc = liblinux_pal_set_control_terminal(&ti, 0);
    if (rc == 0)
        pty_core_set_session(&pty_g_core, &o->h, sid, liblinux_pal_get_pgrp(sid) > 0 ? liblinux_pal_get_pgrp(sid) : sid);
}

static long pty_g_open_slave_at(const char *path, unsigned idx, unsigned inst,
                                const struct pty_devpts_mount *mnt, unsigned flags) {
    struct pty_node_info ni;
    int rc = pty_core_slave_info(&pty_g_core, idx, inst, &ni);
    if (rc)
        return rc; // -ENOENT
    unsigned acc = flags & 3u;
    if (acc == 3)
        return -PTY_EINVAL;
    if (!(flags & PTY_LINUX_O_PATH)) {
        if (mnt->flags & 4UL) // MS_NODEV
            return -PTY_EACCES;
        if ((mnt->flags & 1UL) && ((flags & 3u) || (flags & 512u))) // MS_RDONLY write
            return -PTY_EROFS;
        unsigned want = acc == 2 ? 6u : acc == 1 ? 2u : 4u;
        rc = pty_g_dac(ni.mode, ni.uid, ni.gid, want);
        if (rc)
            return rc;
    }

    if (flags & PTY_LINUX_O_PATH) {
        // O_PATH creates a path-only reference without opening the tty driver.
        struct pty_glue_open *po = malloc(sizeof *po);
        if (!po)
            return -PTY_ENOMEM;
        pty_g_init_node(po, 1, path);
        po->st_mode = 0020000u | ni.mode;
        po->st_uid = ni.uid;
        po->st_gid = ni.gid;
        po->st_ino = ni.ino;
        po->st_rdev = ni.rdev;
        po->node.mode = po->st_mode;
        int pfd = pty_g_find_fd();
        if (pfd < 0) {
            free(po);
            return pfd;
        }
        zx_handle_t ev = 0;
        if (zx_event_create(0, &ev)) {
            free(po);
            return -PTY_ENOMEM;
        }
        handles[pfd].event = ev;
        fd_set_file((unsigned)pfd, &po->node);
        handles[pfd].flags = flags & (3 | 0x800);
        handles[pfd].cloexec = !!(flags & 0x80000);
        handles[pfd].pos = 0;
        po->open_flags = flags;
        return pfd;
    }

    struct pty_handle sh;
    rc = pty_core_open_slave_index(&pty_g_core, idx, inst, &sh);
    if (rc)
        return rc;
    struct pty_vmo_map *map = pty_g_map_by_pair(sh.pair);
    if (!map) {
        pty_core_close(&pty_g_core, &sh);
        return -PTY_EIO;
    }
    struct pty_glue_open *o = malloc(sizeof *o);
    if (!o) {
        pty_core_close(&pty_g_core, &sh);
        return -PTY_ENOMEM;
    }
    pty_g_map_ref(map);
    pty_g_init_node(o, 1, path);
    o->h = sh;
    o->map = map;
    o->st_mode = ni.mode;
    o->st_uid = ni.uid;
    o->st_gid = ni.gid;
    pty_g_set_node_meta(o);
    long fd = pty_g_install_char_fd(o, flags, 3);
    if (fd >= 0)
        pty_g_try_open_ctty(o, flags);
    return fd;
}

long pty_path(const char *path, long nr, uint64_t *x) {
    pty_g_ensure_init();
    if (!path || !x)
        return -38; // ENOSYS sentinel: not ours
    int kind = PTY_PATH_NONE;
    unsigned idx = 0;
    struct pty_devpts_mount mnt;
    int pr = pty_core_path_lookup(&pty_g_core, path, &kind, &idx, &mnt);
    if (pr != 0)
        return -38; // not under /dev/ptmx or any devpts mount

    unsigned mode = 0, uid = 0, gid = 0;
    uint64_t rdev = 0, ino = 0;
    struct pty_node_info ni;
    if (kind == PTY_PATH_DIR) {
        mode = 0040755u;
        uid = 0;
        gid = mnt.setgid ? mnt.gid : 0u;
        ino = 1;
    } else if (kind == PTY_PATH_PTMX_DEV || kind == PTY_PATH_PTMX_IN_FS) {
        mode = 0020000u | (mnt.ptmxmode & 0777u);
        uid = mnt.setuid ? mnt.uid : 0u;
        gid = mnt.setgid ? mnt.gid : 0u;
        rdev = pty_ptmx_rdev();
        ino = 2;
    } else if (kind == PTY_PATH_SLAVE) {
        if (pty_core_slave_info(&pty_g_core, idx, mnt.instance_id, &ni)) {
            if (nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat)
                return -PTY_ENOENT;
            return -38;
        }
        mode = 0020000u | ni.mode;
        uid = ni.uid;
        gid = ni.gid;
        rdev = ni.rdev;
        ino = ni.ino;
    } else {
        // Non-numeric non-ptmx name inside a devpts directory: directory exists, entry does not.
        if (nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat)
            return -PTY_ENOENT;
        return -38;
    }

    if (nr == FL_newfstatat) {
        uint64_t st[16];
        pty_g_fill_stat(st, mode, ino, rdev, uid, gid);
        return copyout(x[2], st, sizeof st) < 0 ? -14 : 0;
    }
    if (nr == FL_faccessat) {
        unsigned am = (unsigned)x[2];
        if (am & ~7u)
            return -PTY_EINVAL;
        if ((mnt.flags & 1UL) && (am & 2u)) // MS_RDONLY write check
            return -PTY_EROFS;
        return pty_g_dac(mode & 0777u, uid, gid, am);
    }
    if (nr != FL_openat)
        return -38;

    unsigned flags = (unsigned)x[2];
    if ((flags & 192u) == 192u && !(flags & PTY_LINUX_O_PATH)) // O_CREAT|O_EXCL
        return -PTY_EEXIST;
    if ((flags & PTY_LINUX_O_DIRECTORY) && kind != PTY_PATH_DIR)
        return -PTY_ENOTDIR;
    if (kind == PTY_PATH_DIR) {
        if ((flags & 3u) || (flags & 512u)) // no write or O_TRUNC on directory
            return -PTY_EISDIR;
        int fd = pty_g_find_fd();
        if (fd < 0)
            return fd;
        struct pty_glue_open *o = malloc(sizeof *o);
        if (!o)
            return -PTY_ENOMEM;
        pty_g_init_node(o, 2, mnt.target);
        o->open_flags = flags;
        zx_handle_t ev = 0;
        if (zx_event_create(0, &ev)) {
            free(o);
            return -PTY_ENOMEM;
        }
        zx_object_signal(ev, 0, ZX_USER_SIGNAL_0);
        handles[fd].event = ev;
        fd_set_file((unsigned)fd, &o->node);
        handles[fd].flags = flags & (3 | 0x800);
        handles[fd].cloexec = !!(flags & 0x80000);
        handles[fd].pos = 0;
        return fd;
    }

    if ((flags & 3u) == 3)
        return -PTY_EINVAL;
    if (kind == PTY_PATH_SLAVE)
        return pty_g_open_slave_at(path, idx, mnt.instance_id, &mnt, flags);

    // Opening ptmx creates a new pair and returns the master fd.
    unsigned acc = flags & 3u;
    if (!(flags & PTY_LINUX_O_PATH)) {
        if (mnt.flags & 4UL) // MS_NODEV
            return -PTY_EACCES;
        if ((mnt.flags & 1UL) && ((flags & 3u) || (flags & 512u)))
            return -PTY_EROFS;
        int drc = pty_g_dac(mode & 0777u, uid, gid, acc == 2 ? 6u : acc == 1 ? 2u : 4u);
        if (drc)
            return drc;
        return pty_g_open_ptmx(path, &mnt, flags);
    }
    // O_PATH on /dev/ptmx: path-only fd, no new pair.
    struct pty_glue_open *po = malloc(sizeof *po);
    if (!po)
        return -PTY_ENOMEM;
    pty_g_init_node(po, 0, path);
    po->st_mode = mode;
    po->st_uid = uid;
    po->st_gid = gid;
    po->st_ino = ino;
    po->st_rdev = rdev;
    po->node.mode = mode;
    po->open_flags = flags;
    int pfd = pty_g_find_fd();
    if (pfd < 0) {
        free(po);
        return pfd;
    }
    zx_handle_t ev = 0;
    if (zx_event_create(0, &ev)) {
        free(po);
        return -PTY_ENOMEM;
    }
    handles[pfd].event = ev;
    fd_set_file((unsigned)pfd, &po->node);
    handles[pfd].flags = flags & (3 | 0x800);
    handles[pfd].cloexec = !!(flags & 0x80000);
    handles[pfd].pos = 0;
    return pfd;
}

void pty_close(int fd, const struct file *file) {
    if (!pty_node_is(file))
        return;
    struct pty_glue_open *o = (struct pty_glue_open *)(uintptr_t)file;
    if (o->magic != PTY_GLUE_OPEN_MAGIC || o->closed)
        return;
    FOR_OPEN_FD(int, j, 0) {
        if (j != fd && handles[j].file == file)
            return; // another alias descriptor still shares this open description
    }
    o->closed = 1;
    if (o->map) {
        pty_core_close(&pty_g_core, &o->h);
        pty_g_map_unref(o->map);
    }
    o->magic = 0;
    free(o);
}

int pty_mount_devpts(const char *target, unsigned long flags, const char *options) {
    pty_g_ensure_init();
    return pty_core_mount_devpts(&pty_g_core, target, flags, options);
}
int pty_umount_devpts(const char *target) {
    pty_g_ensure_init();
    return pty_core_umount_devpts(&pty_g_core, target);
}
int pty_is_devpts_mount(const char *target) {
    pty_g_ensure_init();
    return pty_core_is_devpts_mount(&pty_g_core, target);
}
int pty_is_devpts_path(const char *path) {
    if (!path)
        return 0;
    pty_g_ensure_init();
    int kind = PTY_PATH_NONE;
    unsigned idx = 0;
    struct pty_devpts_mount mnt;
    if (pty_core_path_lookup(&pty_g_core, path, &kind, &idx, &mnt) != 0)
        return 0;
    return kind == PTY_PATH_DIR || kind == PTY_PATH_PTMX_IN_FS || kind == PTY_PATH_SLAVE;
}
long pty_statfs_path(const char *path, uint64_t out_ptr) {
    if (!pty_is_devpts_path(path))
        return -38; // sentinel not devpts (caller handles; or -ENOENT for missing child)
    int kind = PTY_PATH_NONE;
    unsigned idx = 0;
    struct pty_devpts_mount mnt;
    pty_core_path_lookup(&pty_g_core, path, &kind, &idx, &mnt);
    if (kind == PTY_PATH_NONE)
        return -PTY_ENOENT;
    if (kind == PTY_PATH_SLAVE) {
        struct pty_node_info ni;
        if (pty_core_slave_info(&pty_g_core, idx, mnt.instance_id, &ni))
            return -PTY_ENOENT;
    }
    struct guest_statfs info = fs_info(PTY_DEVPTS_SUPER_MAGIC, 0, 0, 0, 0, 0);
    info.bsize = 1024;
    info.frsize = 1024;
    info.namelen = 255;
    if (mnt.flags & 1UL) info.flags |= 1; // ST_RDONLY
    if (mnt.flags & 2UL) info.flags |= 2; // ST_NOSUID
    if (mnt.flags & 4UL) info.flags |= 4; // ST_NODEV
    if (mnt.flags & 8UL) info.flags |= 8; // ST_NOEXEC
    return copyout(out_ptr, &info, sizeof info) < 0 ? -14 : 0;
}

// ==================== Blocking I/O (gate released only outside core lock) ====================

struct pty_g_io_ctx {
    int fd;
    const struct file *file;
    zx_handle_t ev_snap;
    zx_handle_t pinned_ev;
    zx_handle_t sig_ev;
    struct pty_handle h;
    struct pty_vmo_map *map;
    int poll_begun;
};

static int pty_g_io_begin(struct pty_g_io_ctx *c, struct pty_glue_open *o, int fd) {
    memset(c, 0, sizeof *c);
    c->fd = fd;
    c->file = &o->node;
    c->h = o->h;
    c->map = o->map;
    c->ev_snap = handles[fd].event;
    if (zx_handle_duplicate(o->map->ev[o->h.side == PTY_SIDE_MASTER ? 0 : 1],
                            ZX_RIGHT_WAIT | ZX_RIGHT_DUPLICATE | ZX_RIGHT_SIGNAL,
                            &c->pinned_ev)) {
        if (zx_handle_duplicate(o->map->ev[o->h.side == PTY_SIDE_MASTER ? 0 : 1],
                                ZX_RIGHT_SAME_RIGHTS, &c->pinned_ev))
            return -PTY_EIO;
    }
    pty_g_map_ref(c->map); // keeps VMO mapped across guest_wait_unlock windows
    if (fl_poll_begin(0, 0, 0, &c->sig_ev)) {
        zx_handle_close(c->pinned_ev);
        c->pinned_ev = 0;
        pty_g_map_unref(c->map);
        return -PTY_ENOMEM;
    }
    c->poll_begun = 1;
    return 0;
}

static long pty_g_io_end(struct pty_g_io_ctx *c, long rc) {
    if (c->poll_begun) {
        rc = (long)fl_poll_end(rc);
        c->poll_begun = 0;
        c->sig_ev = 0;
    }
    if (c->pinned_ev) {
        zx_handle_close(c->pinned_ev);
        c->pinned_ev = 0;
    }
    if (c->map)
        pty_g_map_unref(c->map);
    return rc;
}

static int pty_g_wait_cb(void *v, uint64_t timeout_ns, int side, int for_write) {
    struct pty_g_io_ctx *c = v;
    (void)side;
    // Refresh pair-side event signals immediately before sleeping on them.
    uint32_t zs = pty_zx_signals_for(pty_core_poll(&c->h));
    zx_object_signal(c->pinned_ev, PTY_ZX_SIG_ALL, zs);

    uint32_t wf = for_write ? (PTY_ZX_SIG_WRITE | PTY_ZX_SIG_HUP | PTY_ZX_SIG_ERR)
                            : (PTY_ZX_SIG_READ | PTY_ZX_SIG_HUP | PTY_ZX_SIG_ERR);
    zx_time_t deadline;
    if (timeout_ns == UINT64_MAX || timeout_ns > 1000000000ULL)
        deadline = zx_deadline_after(1000000000LL); // periodic state safety tick
    else if (timeout_ns == 0)
        deadline = zx_clock_get_monotonic();
    else
        deadline = zx_deadline_after((int64_t)timeout_ns);

    zx_wait_item_t items[2] = {
        {c->pinned_ev, wf, 0},
        {c->sig_ev, ZX_USER_SIGNAL_0, 0},
    };
    guest_wait_unlock();
    int zrc = zx_object_wait_many(items, 2, deadline);
    guest_wait_lock();

    if ((unsigned)c->fd >= MAXFD || handles[c->fd].file != c->file ||
        handles[c->fd].event != c->ev_snap)
        return -PTY_EBADF; // fd closed/replaced while unlocked
    if (fl_poll_interrupted())
        return -PTY_EINTR;
    if (zrc == 0 || zrc == ZX_ERR_TIMED_OUT || zrc == ZX_ERR_SHOULD_WAIT)
        return 0;
    return -PTY_EIO;
}

static long pty_g_drain_output(struct pty_glue_open *o, int fd) {
    zx_handle_t pinned = 0, sig_ev = 0;
    if (zx_handle_duplicate(o->map->ev[0], ZX_RIGHT_SAME_RIGHTS, &pinned))
        return -PTY_EIO;
    if (fl_poll_begin(0, 0, 0, &sig_ev)) {
        zx_handle_close(pinned);
        return -PTY_ENOMEM;
    }
    zx_handle_t ev_snap = handles[fd].event;
    const struct file *file = &o->node;
    struct pty_handle hh = o->h;
    long rc = 0;
    for (;;) {
        if (pty_core_outq(&hh) <= 0)
            break;
        zx_wait_item_t items[2] = {
            {pinned, PTY_ZX_SIG_READ | PTY_ZX_SIG_HUP, 0},
            {sig_ev, ZX_USER_SIGNAL_0, 0},
        };
        guest_wait_unlock();
        int zrc = zx_object_wait_many(items, 2, zx_deadline_after(1000000000LL));
        guest_wait_lock();
        if (handles[fd].file != file || handles[fd].event != ev_snap) {
            rc = -PTY_EBADF;
            break;
        }
        if (fl_poll_interrupted()) {
            rc = -PTY_EINTR;
            break;
        }
        if (zrc != 0 && zrc != ZX_ERR_TIMED_OUT && zrc != ZX_ERR_SHOULD_WAIT) {
            rc = -PTY_EIO;
            break;
        }
    }
    rc = (long)fl_poll_end(rc);
    zx_handle_close(pinned);
    return rc;
}

static long pty_g_read(struct pty_glue_open *o, int fd, uintptr_t dst, size_t count) {
    if (o->open_flags & PTY_LINUX_O_PATH)
        return -PTY_EBADF;
    if (o->kind == 2)
        return -PTY_EISDIR;
    unsigned f = handles[description((unsigned)fd)].flags;
    if ((f & 3u) == 1)
        return -PTY_EBADF;
    int nb = !!(f & PTY_LINUX_O_NONBLOCK);
    size_t cap = count > 65536 ? 65536 : (count ? count : 1);
    unsigned char *buf = malloc(cap);
    if (!buf)
        return -PTY_ENOMEM;
    struct pty_g_io_ctx ctx;
    int rc = pty_g_io_begin(&ctx, o, fd);
    if (rc) {
        free(buf);
        return rc;
    }
    long r = pty_core_read(&pty_g_core, &ctx.h, buf, count ? cap : 0, nb,
                           pty_g_now, NULL, pty_g_wait_cb, &ctx);
    r = pty_g_io_end(&ctx, r);
    if (r > 0 && copyout((long)dst, buf, (size_t)r) < 0)
        r = -PTY_EFAULT;
    free(buf);
    return r;
}

static long pty_g_write(struct pty_glue_open *o, int fd, uintptr_t src, size_t count) {
    if (o->open_flags & PTY_LINUX_O_PATH)
        return -PTY_EBADF;
    if (o->kind == 2)
        return -PTY_EBADF;
    unsigned f = handles[description((unsigned)fd)].flags;
    if ((f & 3u) == 0)
        return -PTY_EBADF;
    int nb = !!(f & PTY_LINUX_O_NONBLOCK);
    size_t cap = count > 65536 ? 65536 : (count ? count : 1);
    unsigned char *buf = malloc(cap);
    if (!buf)
        return -PTY_ENOMEM;
    if (count && __arch_copy_from_user(buf, (const void *)src, cap)) {
        free(buf);
        return -PTY_EFAULT;
    }
    struct pty_g_io_ctx ctx;
    int rc = pty_g_io_begin(&ctx, o, fd);
    if (rc) {
        free(buf);
        return rc;
    }
    long r = pty_core_write(&pty_g_core, &ctx.h, buf, count, nb,
                            pty_g_now, NULL, pty_g_wait_cb, &ctx);
    r = pty_g_io_end(&ctx, r);
    free(buf);
    return r;
}

static long pty_g_vector(struct pty_glue_open *o, int fd, const struct file *file,
                         uint64_t *x, int reading) {
    if (x[2] > 1024)
        return -PTY_EINVAL;
    long done = 0;
    for (uint64_t i = 0; i < x[2]; ++i) {
        uint64_t v[2];
        if (__arch_copy_from_user(v, (const void *)(uintptr_t)(x[1] + i * 16), sizeof v))
            return done ? done : -PTY_EFAULT;
        if (!v[1])
            continue;
        long r = reading ? pty_g_read(o, fd, (uintptr_t)v[0], (size_t)v[1])
                         : pty_g_write(o, fd, (uintptr_t)v[0], (size_t)v[1]);
        if (r < 0)
            return done ? done : r;
        done += r;
        if ((uint64_t)r < v[1])
            break;
    }
    (void)file;
    return done;
}

// ==================== Ioctl marshaling ====================

static int pty_g_cp_in(void *dst, uint64_t ptr, size_t n) {
    if (__arch_copy_from_user(dst, (const void *)(uintptr_t)ptr, n))
        return -PTY_EFAULT;
    return 0;
}
static int pty_g_cp_out(uint64_t ptr, const void *src, size_t n) {
    return copyout((long)ptr, src, n) < 0 ? -PTY_EFAULT : 0;
}

static long pty_g_peer_open(struct pty_glue_open *o, unsigned flags) {
    if (o->kind != 0 || !o->map || !o->h.pair)
        return -PTY_EIO; // Linux ptm_open_peer returns EIO on non-master
    if ((flags & 3u) == 3)
        return -PTY_EINVAL;
    flags &= ~(64u | 128u | 512u); // drop O_CREAT|O_EXCL|O_TRUNC for existing node

    struct pty_handle sh;
    int rc = pty_core_open_slave_pair(&pty_g_core, o->h.pair, o->h.generation, &sh);
    if (rc)
        return rc;

    char spath[64];
    snprintf(spath, sizeof spath, "/dev/pts/%u", sh.pair->index);
    struct pty_glue_open *so = malloc(sizeof *so);
    if (!so) {
        pty_core_close(&pty_g_core, &sh);
        return -PTY_ENOMEM;
    }
    pty_g_init_node(so, 1, spath);
    pty_g_map_ref(o->map);
    so->h = sh;
    so->map = o->map; // one map ref for so
    so->st_mode = sh.pair->mode;
    so->st_uid = sh.pair->uid;
    so->st_gid = sh.pair->gid;
    pty_g_set_node_meta(so);
    long fd = pty_g_install_char_fd(so, flags, 3);
    if (fd >= 0)
        pty_g_try_open_ctty(so, flags);
    return fd;
}

static long pty_g_tiocsctty_pal(struct pty_glue_open *o, int fd, int steal) {
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    (void)uid;
    (void)gid;
    int sid = liblinux_pal_get_sid();
    if (sid <= 0) {
        struct pty_ioctl_arg a;
        memset(&a, 0, sizeof a);
        a.val = steal;
        struct pty_caller caller = {(int)pid, (int)pid, (int)pid, guest_mount_capable()};
        return pty_core_ioctl(&pty_g_core, &o->h, PTY_IOC_TIOCSCTTY, &a, &caller);
    }
    struct tty_info ti;
    memset(&ti, 0, sizeof ti);
    ti.tty_dev_no = o->h.pair ? (unsigned)pty_slave_rdev(o->h.pair->index) : (unsigned)o->st_rdev;
    ti.tty_name = o->pathbuf;
    ti.tty_sid = o->h.pair ? o->h.pair->session_sid : 0;
    ti.f_mode = ((handles[description((unsigned)fd)].flags & 3u) == 1u) ? 2u : 1u;
    int rc = liblinux_pal_set_control_terminal(&ti, steal);
    if (rc)
        return rc;
    int psid = liblinux_pal_get_sid();
    int pgrp = psid > 0 ? liblinux_pal_get_pgrp(psid) : 0;
    if (psid <= 0)
        psid = sid;
    pty_core_set_session(&pty_g_core, &o->h, psid, pgrp > 0 ? pgrp : psid);
    return 0;
}

static long pty_g_tiocspgrp_pal(struct pty_glue_open *o, uint64_t argp) {
    int pgid = 0;
    int rc = pty_g_cp_in(&pgid, argp, sizeof pgid);
    if (rc)
        return rc;
    if (pgid < 0)
        return -PTY_EINVAL;
    int sid = liblinux_pal_get_sid();
    if (sid > 0) {
        // Use liblinux PAL's shared session/terminal table when initialized.
        if (!o->h.pair)
            return -PTY_ENOTTY;
        int owner_sid = o->h.pair->session_sid ? o->h.pair->session_sid : sid;
        if (owner_sid != sid)
            return -PTY_ENOTTY;
        int prc = liblinux_pal_set_pgrp(sid, pgid);
        if (prc)
            return prc;
        pty_core_set_session(&pty_g_core, &o->h, sid, pgid);
        return 0;
    }
    struct pty_ioctl_arg a;
    memset(&a, 0, sizeof a);
    a.pgrp = pgid;
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    struct pty_caller caller = {(int)pid, (int)pid, sid, guest_mount_capable()};
    return pty_core_ioctl(&pty_g_core, &o->h, PTY_IOC_TIOCSPGRP, &a, &caller);
}

static long pty_g_ioctl(struct pty_glue_open *o, int fd, unsigned long cmd, uint64_t argp) {
    if (o->open_flags & PTY_LINUX_O_PATH)
        return -PTY_EBADF;
    if (o->kind == 2)
        return -PTY_ENOTTY;

    struct pty_ioctl_arg a;
    memset(&a, 0, sizeof a);
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    int lsid = liblinux_pal_get_sid(), lpg = liblinux_pal_get_pgid();
    struct pty_caller caller = {
        (int)pid,
        lpg > 0 ? lpg : (int)pid,
        lsid > 0 ? lsid : (int)pid,
        guest_mount_capable()
    };
    long rc = 0;
    int drain = 0;
    int out_kind = 0; // 1:tios 2:tios2 3:termio 4:ws 5:val 6:uval 7:pgrp 8:sid

    switch (cmd) {
    case PTY_IOC_TIOCGPTPEER:
        return pty_g_peer_open(o, (unsigned)argp);
    case PTY_IOC_TIOCSCTTY:
        return pty_g_tiocsctty_pal(o, fd, (int)argp);
    case PTY_IOC_TIOCSPGRP:
        return pty_g_tiocspgrp_pal(o, argp);
    case PTY_IOC_FIONBIO: {
        int en = 0;
        if (pty_g_cp_in(&en, argp, sizeof en))
            return -PTY_EFAULT;
        return change_fd_flags((unsigned)fd, 0x800, en ? 0x800 : 0);
    }
    case PTY_IOC_FIONCLEX:
    case PTY_IOC_FIOCLEX:
        return -38; // runner generic ioctl handles these

    // Pointer inputs read before core call.
    case PTY_IOC_TCSETS:
        if (pty_g_cp_in(&a.tios, argp, sizeof a.tios)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETSW:
        drain = 1;
        if (pty_g_cp_in(&a.tios, argp, sizeof a.tios)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETSF:
        drain = 1;
        if (pty_g_cp_in(&a.tios, argp, sizeof a.tios)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETS2:
        if (pty_g_cp_in(&a.tios2, argp, sizeof a.tios2)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETSW2:
        drain = 1;
        if (pty_g_cp_in(&a.tios2, argp, sizeof a.tios2)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETSF2:
        drain = 1;
        if (pty_g_cp_in(&a.tios2, argp, sizeof a.tios2)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETA:
        if (pty_g_cp_in(&a.termio, argp, sizeof a.termio)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETAW:
        drain = 1;
        if (pty_g_cp_in(&a.termio, argp, sizeof a.termio)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TCSETAF:
        drain = 1;
        if (pty_g_cp_in(&a.termio, argp, sizeof a.termio)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TIOCSWINSZ:
        if (pty_g_cp_in(&a.ws, argp, sizeof a.ws)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TIOCSPTLCK:
    case PTY_IOC_TIOCPKT:
        // Both take int __user * in Linux (pty_set_lock / pty_set_pktmode get_user).
        if (pty_g_cp_in(&a.val, argp, sizeof a.val)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TIOCSSOFTCAR:
        if (pty_g_cp_in(&a.uval, argp, sizeof a.uval)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TIOCSETD:
        if (pty_g_cp_in(&a.val, argp, sizeof a.val)) return -PTY_EFAULT;
        break;
    case PTY_IOC_TIOCSTI: {
        unsigned char ch = 0;
        if (pty_g_cp_in(&ch, argp, 1)) return -PTY_EFAULT;
        a.val = ch;
        break;
    }

    // By-value arguments.
    case PTY_IOC_TCXONC:
    case PTY_IOC_TCFLSH:
    case PTY_IOC_TCSBRK:
    case PTY_IOC_TCSBRKP:
    case PTY_IOC_TIOCSBRK:
    case PTY_IOC_TIOCSIG:
        a.val = (int)argp;
        break;
    case PTY_IOC_TIOCEXCL:
    case PTY_IOC_TIOCNXCL:
    case PTY_IOC_TIOCCBRK:
    case PTY_IOC_TIOCNOTTY:
        break;
    case PTY_IOC_TIOCVHANGUP:
        if (!guest_mount_capable())
            return -PTY_EPERM;
        break;

    // Pointer outputs written after core call.
    case PTY_IOC_TCGETS: out_kind = 1; break;
    case PTY_IOC_TCGETS2: out_kind = 2; break;
    case PTY_IOC_TCGETA: out_kind = 3; break;
    case PTY_IOC_TIOCGWINSZ: out_kind = 4; break;
    case PTY_IOC_TIOCGPTLCK:
        out_kind = 5;
        break;
    case PTY_IOC_TIOCGPKT:
    case PTY_IOC_TIOCGEXCL:
    case PTY_IOC_TIOCGSOFTCAR:
    case PTY_IOC_FIONREAD:
    case PTY_IOC_TIOCOUTQ:
    case PTY_IOC_TIOCGETD:
        out_kind = 5;
        break;
    case PTY_IOC_TIOCGPTN: out_kind = 6; break;
    case PTY_IOC_TIOCGPGRP: out_kind = 7; break;
    case PTY_IOC_TIOCGSID: out_kind = 8; break;
    default:
        return -PTY_ENOTTY;
    }

    if (drain) {
        rc = pty_g_drain_output(o, fd);
        if (rc)
            return rc;
    }
    rc = pty_core_ioctl(&pty_g_core, &o->h, cmd, &a, &caller);
    if (rc)
        return rc;

    switch (out_kind) {
    case 0: return 0;
    case 1: return pty_g_cp_out(argp, &a.tios, sizeof a.tios);
    case 2: return pty_g_cp_out(argp, &a.tios2, sizeof a.tios2);
    case 3: return pty_g_cp_out(argp, &a.termio, sizeof a.termio);
    case 4: return pty_g_cp_out(argp, &a.ws, sizeof a.ws);
    case 5: return pty_g_cp_out(argp, &a.val, sizeof a.val);
    case 6: return pty_g_cp_out(argp, &a.uval, sizeof a.uval);
    case 7: {
        if (o->h.pair && o->h.pair->session_sid > 0) {
            int pg = liblinux_pal_get_pgrp(o->h.pair->session_sid);
            if (pg > 0)
                a.pgrp = pg;
        }
        return pty_g_cp_out(argp, &a.pgrp, sizeof a.pgrp);
    }
    case 8: return pty_g_cp_out(argp, &a.sid, sizeof a.sid);
    default: return -PTY_EINVAL;
    }
}

// ==================== getdents64, fstat/fstatfs/lseek, pty_fd, poll ====================

static long pty_g_getdents(struct pty_glue_open *o, int fd, uint64_t dirp, size_t count) {
    if (o->open_flags & PTY_LINUX_O_PATH)
        return -PTY_EBADF;
    if (o->kind != 2)
        return -PTY_ENOTDIR;
    int kind = PTY_PATH_NONE;
    unsigned idx = 0;
    struct pty_devpts_mount mnt;
    if (pty_core_path_lookup(&pty_g_core, o->pathbuf, &kind, &idx, &mnt) != 0 || kind != PTY_PATH_DIR)
        return -PTY_ENOENT;

    unsigned *list = malloc(PTY_MAX_PAIRS * sizeof *list);
    if (!list)
        return -PTY_ENOMEM;
    int n = pty_core_list_indices(&pty_g_core, mnt.instance_id, list, PTY_MAX_PAIRS);
    if (n < 0)
        n = 0;

    size_t used = 0;
    size_t pos = handles[description((unsigned)fd)].pos;
    size_t total = 3 + (size_t)n; // ., .., ptmx, then numeric slave names
    while (pos < total) {
        const char *name = NULL;
        char num[16];
        uint64_t ino = 1;
        uint8_t dtype = 4; // DT_DIR
        if (pos == 0) {
            name = ".";
        } else if (pos == 1) {
            name = "..";
            ino = 1000000;
        } else if (pos == 2) {
            name = "ptmx";
            ino = 2;
            dtype = 2; // DT_CHR
        } else {
            unsigned si = list[pos - 3];
            snprintf(num, sizeof num, "%u", si);
            name = num;
            ino = si + 3u;
            dtype = 2;
        }
        size_t namelen = strlen(name);
        size_t rlen = (19 + namelen + 8) & ~(size_t)7;
        if (rlen > count - used) {
            free(list);
            return used ? (long)used : -PTY_EINVAL;
        }
        unsigned char rec[280];
        memset(rec, 0, sizeof rec);
        uint64_t off = pos + 1;
        uint16_t rl = (uint16_t)rlen;
        memcpy(rec, &ino, 8);
        memcpy(rec + 8, &off, 8);
        memcpy(rec + 16, &rl, 2);
        rec[18] = dtype;
        memcpy(rec + 19, name, namelen); // trailing NUL and alignment already zero
        if (copyout((long)(dirp + used), rec, rlen) < 0) {
            free(list);
            return -PTY_EFAULT;
        }
        used += rlen;
        pos++;
        handles[description((unsigned)fd)].pos = pos;
    }
    free(list);
    return (long)used;
}

long pty_fd(const struct file *file, int fd, long nr, uint64_t *x) {
    if (!pty_node_is(file))
        return -38; // sentinel not handled by pty_fd
    if ((unsigned)fd >= MAXFD || handles[fd].file != file || !x)
        return -PTY_EBADF;
    struct pty_glue_open *o = (struct pty_glue_open *)(uintptr_t)file;
    if (o->magic != PTY_GLUE_OPEN_MAGIC || o->closed)
        return -PTY_EBADF;

    switch (nr) {
    case FL_read:
        return pty_g_read(o, fd, (uintptr_t)x[1], (size_t)x[2]);
    case FL_write:
        return pty_g_write(o, fd, (uintptr_t)x[1], (size_t)x[2]);
    case FL_pread64:
    case FL_pwrite64:
    case FL_preadv:
    case FL_pwritev:
        return -PTY_ESPIPE;
    case FL_readv:
        return pty_g_vector(o, fd, file, x, 1);
    case FL_writev:
        return pty_g_vector(o, fd, file, x, 0);
    case FL_ioctl:
        return pty_g_ioctl(o, fd, (unsigned long)x[1], x[2]);
    case FL_fstat: {
        uint64_t st[16];
        unsigned smode = o->st_mode ? o->st_mode : o->node.mode;
        pty_g_fill_stat(st, smode, o->st_ino, o->st_rdev, o->st_uid, o->st_gid);
        return copyout((long)x[1], st, sizeof st) < 0 ? -PTY_EFAULT : 0;
    }
    case FL_fstatfs: {
        unsigned flg = 0;
        int kind = PTY_PATH_NONE;
        unsigned idx = 0;
        struct pty_devpts_mount mnt;
        if (pty_core_path_lookup(&pty_g_core, file->path, &kind, &idx, &mnt) == 0)
            flg = mnt.flags;
        struct guest_statfs info = fs_info(PTY_DEVPTS_SUPER_MAGIC, 0, 0, 0, 0, 0);
        info.bsize = info.frsize = 1024;
        info.namelen = 255;
        info.flags |= (flg & 15UL);
        return copyout((long)x[1], &info, sizeof info) < 0 ? -PTY_EFAULT : 0;
    }
    case FL_lseek: {
        if (o->kind != 2)
            return -PTY_ESPIPE;
        unsigned long whence = (unsigned long)x[2];
        if (whence > 1)
            return -PTY_EINVAL;
        long pos = whence == 0 ? 0 : (long)handles[description((unsigned)fd)].pos;
        if (__builtin_add_overflow(pos, (long)x[1], &pos) || pos < 0)
            return -PTY_EINVAL;
        handles[description((unsigned)fd)].pos = (size_t)pos;
        return pos;
    }
    case FL_getdents64:
        return pty_g_getdents(o, fd, x[1], (size_t)x[2]);
    default:
        return -38; // fall back to runner generic handling (fcntl, fsync, etc.)
    }
}

int pty_poll(int fd, struct fl_pollfd *p, struct fl_poll_source *s) {
    if (!p || !s || fd < 0 || (unsigned)fd >= MAXFD)
        return -38;
    const struct file *file = handles[fd].file;
    if (!pty_node_is(file))
        return -38;
    struct pty_glue_open *o = (struct pty_glue_open *)(uintptr_t)file;
    if (o->magic != PTY_GLUE_OPEN_MAGIC || o->closed)
        return -38;

    s->socket = NULL;
    s->read_hangup = 0;
    s->priority = 0;
    if (o->kind == 2) {
        if (!handles[fd].event)
            return -PTY_EBADF;
        zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_0);
        s->handle = handles[fd].event;
        s->read = s->write = ZX_USER_SIGNAL_0;
        s->hangup = s->error = 0;
        p->revents = p->events & (1 | 4 | 64 | 256);
        return 0;
    }
    if (!o->map || (o->open_flags & PTY_LINUX_O_PATH)) {
        s->handle = handles[fd].event;
        s->read = s->write = 0;
        s->hangup = s->error = 0;
        p->revents = PTY_POLLNVAL;
        return 0;
    }

    unsigned r = pty_core_poll(&o->h);
    uint32_t zs = pty_zx_signals_for(r);
    zx_object_signal(handles[fd].event, PTY_ZX_SIG_ALL, zs);
    s->handle = handles[fd].event;
    s->read = PTY_ZX_SIG_READ;
    s->write = PTY_ZX_SIG_WRITE;
    s->hangup = PTY_ZX_SIG_HUP;
    s->error = PTY_ZX_SIG_ERR;
    s->priority = PTY_ZX_SIG_PRI;
    p->revents = (uint16_t)(r & ((unsigned)p->events | PTY_POLLHUP | PTY_POLLERR));
    return 0;
}

// Close every PTY descriptor of this supervisor (call from exit/exec teardown paths).
void pty_close_all(void) {
    FOR_OPEN_FD(int, i, 0) {
        if (pty_node_is(handles[i].file))
            close_fd(i);
    }
}

// ==================== Cross-process fork and SCM_RIGHTS sharing ====================

struct pty_fork_rec {
    uint32_t magic, fd, leader, kind, side, flags, cloexec;
    uint64_t pos;
    char path[PTY_PATH_LEN];
};

static void pty_g_close_parts(zx_handle_t parts[3], unsigned n) {
    for (unsigned i = 0; i < n && i < 3; ++i) {
        if (parts[i]) {
            zx_handle_close(parts[i]);
            parts[i] = 0;
        }
    }
}

static int pty_g_install_on_fd(int fd, const struct file *node, unsigned flags,
                               unsigned cloexec, size_t pos, zx_handle_t ev_own) {
    handles[fd].event = ev_own;
    fd_set_file((unsigned)fd, node);
    handles[fd].flags = flags & (3u | PTY_LINUX_O_NONBLOCK);
    handles[fd].cloexec = cloexec != 0;
    handles[fd].pos = pos;
    return 0;
}

// Snapshot all PTY descriptors to the private fork channel (right after
// snapshot_socketpairs). Child must call pty_fork_inherit(channel, count) right
// after inherit_socketpairs. Pair VMO + shared side event objects are duplicated
// to child so parent and child operate on the exact same PTY pair.
int pty_fork_snapshot(zx_handle_t channel, unsigned *count_out) {
    pty_g_ensure_init();
    if (!channel || !count_out)
        return -PTY_EINVAL;
    *count_out = 0;
    FOR_OPEN_FD(int, fd, 0) {
        const struct file *file = handles[fd].file;
        if (!pty_node_is(file))
            continue;
        struct pty_glue_open *o = (struct pty_glue_open *)(uintptr_t)file;
        if (o->magic != PTY_GLUE_OPEN_MAGIC || o->closed)
            continue;
        int lead = fd;
        FOR_OPEN_FD(int, j, 0) {
            if (handles[j].file == file) {
                lead = j;
                break;
            }
        }
        struct pty_fork_rec rec;
        memset(&rec, 0, sizeof rec);
        rec.magic = PTY_FORK_MAGIC;
        rec.fd = (unsigned)fd;
        rec.leader = (unsigned)lead;
        rec.kind = (unsigned)o->kind;
        rec.side = (unsigned)(o->kind <= 1 ? o->h.side : 0);
        rec.flags = handles[description((unsigned)fd)].flags;
        rec.cloexec = handles[fd].cloexec ? 1u : 0u;
        rec.pos = handles[description((unsigned)fd)].pos;
        size_t pn = strlen(o->pathbuf); if (pn >= sizeof rec.path) pn = sizeof rec.path - 1;
        memcpy(rec.path, o->pathbuf, pn);

        zx_handle_t parts[3] = {0, 0, 0};
        unsigned np = 0;
        if (o->kind <= 1 && o->map && fd == lead) {
            if (zx_handle_duplicate(o->map->vmo, ZX_RIGHT_SAME_RIGHTS, &parts[0])) {
                pty_g_close_parts(parts, 3);
                return -PTY_ENOMEM;
            }
            if (zx_handle_duplicate(o->map->ev[0], ZX_RIGHT_SAME_RIGHTS, &parts[1])) {
                pty_g_close_parts(parts, 3);
                return -PTY_ENOMEM;
            }
            if (zx_handle_duplicate(o->map->ev[1], ZX_RIGHT_SAME_RIGHTS, &parts[2])) {
                pty_g_close_parts(parts, 3);
                return -PTY_ENOMEM;
            }
            np = 3;
        }
        int zrc = zx_channel_write(channel, 0, &rec, sizeof rec, parts, np);
        if (zrc)
            return zrc;
        (*count_out)++;
    }
    return 0;
}

int pty_fork_inherit(zx_handle_t channel, unsigned count) {
    pty_g_ensure_init();
    if (count > MAXFD)
        return -PTY_EINVAL;
    while (count--) {
        struct pty_fork_rec rec;
        zx_handle_t parts[3] = {0, 0, 0};
        uint32_t bytes = 0, np = 0;
        memset(&rec, 0, sizeof rec);
        int zrc = zx_channel_read(channel, 0, &rec, parts, sizeof rec, 3, &bytes, &np);
        if (zrc) {
            pty_g_close_parts(parts, np);
            return zrc;
        }
        unsigned expected_np = (rec.kind == 2 || rec.fd != rec.leader) ? 0u : 3u;
        if (bytes != sizeof rec || rec.magic != PTY_FORK_MAGIC ||
            rec.fd >= MAXFD || handles[rec.fd].file || rec.leader > rec.fd ||
            rec.kind > 2 || rec.side > 1 || np != expected_np ||
            !memchr(rec.path, 0, sizeof rec.path)) {
            pty_g_close_parts(parts, np);
            return -PTY_EINVAL;
        }
        unsigned fd = rec.fd;

        if (rec.fd != rec.leader) {
            // Alias sharing an earlier leader's open description in this child.
            const struct file *lead_file = by_fd(rec.leader);
            if (!lead_file || !pty_node_is(lead_file)) {
                pty_g_close_parts(parts, np);
                return -PTY_EINVAL;
            }
            struct pty_glue_open *lo = (struct pty_glue_open *)(uintptr_t)lead_file;
            if (lo->kind != (int)rec.kind) {
                pty_g_close_parts(parts, np);
                return -PTY_EINVAL;
            }
            zx_handle_t ev = 0;
            if (handles[rec.leader].event &&
                zx_handle_duplicate(handles[rec.leader].event, ZX_RIGHT_SAME_RIGHTS, &ev)) {
                pty_g_close_parts(parts, np);
                return -PTY_ENOMEM;
            }
            owner[rec.fd] = owner[rec.leader] = rec.leader + 1;
            pty_g_install_on_fd((int)fd, lead_file, rec.flags, rec.cloexec,
                                (size_t)rec.pos, ev);
            continue;
        }

        if (rec.kind == 2) {
            struct pty_glue_open *o = malloc(sizeof *o);
            if (!o) {
                pty_g_close_parts(parts, np);
                return -PTY_ENOMEM;
            }
            pty_g_init_node(o, 2, rec.path);
            o->open_flags = rec.flags;
            zx_handle_t ev = 0;
            if (zx_event_create(0, &ev)) {
                free(o);
                pty_g_close_parts(parts, np);
                return -PTY_ENOMEM;
            }
            zx_object_signal(ev, 0, ZX_USER_SIGNAL_0);
            pty_g_install_on_fd((int)fd, &o->node, rec.flags, rec.cloexec, (size_t)rec.pos, ev);
            continue;
        }

        // Char leader: parts[0]=pair VMO, parts[1]=master event, parts[2]=slave event.
        struct pty_vmo_map *map = NULL;
        int rc = pty_g_map_get(parts[0], parts[1], parts[2], &map); // consumes handles
        parts[0] = parts[1] = parts[2] = 0;
        if (rc)
            return rc;
        (void)pty_core_attach_pair(&pty_g_core, map->pair, map->pair->generation);
        struct pty_handle src = {map->pair, map->pair->generation, (int)rec.side};
        struct pty_handle h;
        rc = pty_core_inherit_ref(&pty_g_core, &src, &h);
        if (rc) {
            pty_g_map_unref(map);
            return rc;
        }
        struct pty_glue_open *o = malloc(sizeof *o);
        if (!o) {
            pty_core_close(&pty_g_core, &h);
            pty_g_map_unref(map);
            return -PTY_ENOMEM;
        }
        pty_g_init_node(o, (int)rec.side == PTY_SIDE_MASTER ? 0 : 1, rec.path);
        o->h = h; // map ref from map_get transfers to o below
        o->map = map;
        o->open_flags = rec.flags;
        o->st_mode = o->kind == 1 ? h.pair->mode : 0666u;
        o->st_uid = o->kind == 1 ? h.pair->uid : 0u;
        o->st_gid = o->kind == 1 ? h.pair->gid : 0u;
        pty_g_set_node_meta(o);
        o->node.mode = o->st_mode;

        zx_handle_t ev = 0;
        if (zx_handle_duplicate(map->ev[o->h.side == PTY_SIDE_MASTER ? 0 : 1],
                                ZX_RIGHT_SAME_RIGHTS, &ev)) {
            pty_core_close(&pty_g_core, &o->h);
            pty_g_map_unref(o->map);
            free(o);
            return -PTY_ENOMEM;
        }
        pty_g_install_on_fd((int)fd, &o->node, rec.flags, rec.cloexec, (size_t)rec.pos, ev);
    }
    return 0;
}

// SCM_RIGHTS export/import helpers (3 handles: VMO + two side events). Main can wire
// a RIGHTS_PTY case in spawn-pipe.inc using these.
int pty_export_fd(int fd, struct pty_export_desc *out, zx_handle_t parts[3], unsigned *nparts) {
    pty_g_ensure_init();
    if (!out || !parts || !nparts || fd < 0 || (unsigned)fd >= MAXFD)
        return -PTY_EINVAL;
    *nparts = 0;
    parts[0] = parts[1] = parts[2] = 0;
    const struct file *file = handles[fd].file;
    struct pty_glue_open *o = pty_g_open_from_file(file);
    if (!o || o->kind > 1 || !o->map)
        return -PTY_EOPNOTSUPP;
    memset(out, 0, sizeof *out);
    out->magic = PTY_EXPORT_MAGIC;
    out->kind = (unsigned)o->kind;
    out->side = (unsigned)o->h.side;
    out->flags = handles[description((unsigned)fd)].flags;
    out->cloexec = handles[fd].cloexec ? 1u : 0u;
    out->pos = 0;
    size_t on = strlen(o->pathbuf); if (on >= sizeof out->path) on = sizeof out->path - 1;
    memcpy(out->path, o->pathbuf, on);
    if (zx_handle_duplicate(o->map->vmo, ZX_RIGHT_SAME_RIGHTS, &parts[0]) ||
        zx_handle_duplicate(o->map->ev[0], ZX_RIGHT_SAME_RIGHTS, &parts[1]) ||
        zx_handle_duplicate(o->map->ev[1], ZX_RIGHT_SAME_RIGHTS, &parts[2])) {
        pty_g_close_parts(parts, 3);
        return -PTY_ENOMEM;
    }
    *nparts = 3;
    return 0;
}

int pty_import_fd(const struct pty_export_desc *in, zx_handle_t parts[3], unsigned nparts, int *fd_out) {
    pty_g_ensure_init();
    if (!in || !parts || !fd_out || nparts != 3 || in->magic != PTY_EXPORT_MAGIC ||
        in->kind > 1 || !memchr(in->path, 0, sizeof in->path))
        return -PTY_EINVAL;
    struct pty_vmo_map *map = NULL;
    int rc = pty_g_map_get(parts[0], parts[1], parts[2], &map); // consumes parts
    if (rc)
        return rc;
    (void)pty_core_attach_pair(&pty_g_core, map->pair, map->pair->generation);
    struct pty_handle src = {map->pair, map->pair->generation, (int)in->side};
    struct pty_handle h;
    rc = pty_core_inherit_ref(&pty_g_core, &src, &h);
    if (rc) {
        pty_g_map_unref(map);
        return rc;
    }
    struct pty_glue_open *o = malloc(sizeof *o);
    if (!o) {
        pty_core_close(&pty_g_core, &h);
        pty_g_map_unref(map);
        return -PTY_ENOMEM;
    }
    pty_g_init_node(o, (int)in->kind == 0 ? 0 : 1, in->path);
    o->h = h;
    o->map = map; // owns map_get's reference
    o->open_flags = in->flags;
    o->st_mode = o->kind == 1 ? h.pair->mode : 0666u;
    o->st_uid = o->kind == 1 ? h.pair->uid : 0u;
    o->st_gid = o->kind == 1 ? h.pair->gid : 0u;
    pty_g_set_node_meta(o);
    o->node.mode = o->st_mode;
    long nfd = pty_g_install_char_fd(o, in->flags, 3);
    if (nfd < 0)
        return (int)nfd;
    handles[nfd].cloexec = in->cloexec != 0;
    *fd_out = (int)nfd;
    return 0;
}
