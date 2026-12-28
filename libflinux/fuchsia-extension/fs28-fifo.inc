// SPDX-License-Identifier: GPL-2.0-only
// Named FIFO backend for files.c. Byte stream and open/close/poll counters live
// in a shared VMO (fs28-fifo-core.h) published via hub wsfile so independent
// guest processes rendezvous on the same ring. FDs reference params[i].file
// (S_IFIFO), so stat/lstat/fstat/statx/access/chmod/unlink/rename/getdents64 and
// close-on-exec reuse the ordinary inode machinery.
#include "fs28-fifo-core.h"
#include <pthread.h>
#include <liblinux/thread.h>
#include <liblinux/poll.h>

#define FL_FIFO_RECHECK (0x20000u | 0x0800u) // RECHECK in zircon-pal/poll.c

struct fl_fifo_map_ent {
    unsigned used, refs, pid;
    struct file *node;         // &params[idx].file; slot not reaped while refs > 0
    struct fl_fifo_ring *ring; // mapped VMO address in this process (or NULL)
};

struct fl_fifo_watch_ctx {
    struct fl_fifo_ring *ring;
    unsigned fmode;
};

#define FL_FIFO_LOCAL_MAPS 256
static struct fl_fifo_map_ent fl_fifo_maps[FL_FIFO_LOCAL_MAPS];
static unsigned fl_fifo_live;

// Waker thread covers cross-process ring updates for local poll/epoll. A slot
// holds non-NULL ring only while ring is mapped, protected by fl_fifo_waker_mtx.
static struct {
    struct fl_fifo_ring *ring;
    uint32_t seq;
} fl_fifo_waker_slots[64];
static pthread_mutex_t fl_fifo_waker_mtx = PTHREAD_MUTEX_INITIALIZER;
static unsigned fl_fifo_waker_pid;
static int fl_fifo_no_waker_thread;

static void *fl_fifo_waker_main(void *unused) {
    (void)unused;
    for (;;) {
        zx_nanosleep(zx_deadline_after(20000000LL));
        struct fl_fifo_ring *changed[64];
        unsigned n = 0;
        pthread_mutex_lock(&fl_fifo_waker_mtx);
        for (unsigned i = 0; i < 64; ++i) {
            struct fl_fifo_ring *r = fl_fifo_waker_slots[i].ring;
            if (!r)
                continue;
            uint32_t s = (uint32_t)atomic_load_explicit(&r->seq, memory_order_relaxed);
            if (s != fl_fifo_waker_slots[i].seq) {
                fl_fifo_waker_slots[i].seq = s;
                if (n < 64)
                    changed[n++] = r;
            }
        }
        pthread_mutex_unlock(&fl_fifo_waker_mtx);
        for (unsigned j = 0; j < n; ++j)
            // sync_wakeup_trad only compares node pointers; never dereferences.
            liblinux_pal_sync_wakeup_trad(changed[j], FL_FIFO_RECHECK, 0);
    }
}

static void fl_fifo_waker_register(struct fl_fifo_ring *r) {
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    if (!fl_fifo_no_waker_thread && fl_fifo_waker_pid != pid) {
        pthread_t th;
        if (!pthread_create(&th, NULL, fl_fifo_waker_main, NULL)) {
            pthread_detach(th);
            fl_fifo_waker_pid = pid;
        }
    }
    if (!fl_fifo_waker_pid)
        return;
    pthread_mutex_lock(&fl_fifo_waker_mtx);
    int found = 0;
    unsigned empty = 64;
    for (unsigned i = 0; i < 64; ++i) {
        if (fl_fifo_waker_slots[i].ring == r)
            found = 1;
        else if (!fl_fifo_waker_slots[i].ring && empty == 64)
            empty = i;
    }
    if (!found && empty < 64) {
        fl_fifo_waker_slots[empty].ring = r;
        fl_fifo_waker_slots[empty].seq = (uint32_t)atomic_load_explicit(&r->seq, memory_order_relaxed);
    }
    pthread_mutex_unlock(&fl_fifo_waker_mtx);
}

static void fl_fifo_waker_unregister(struct fl_fifo_ring *r) {
    pthread_mutex_lock(&fl_fifo_waker_mtx);
    for (unsigned i = 0; i < 64; ++i)
        if (fl_fifo_waker_slots[i].ring == r) {
            fl_fifo_waker_slots[i].ring = NULL;
            fl_fifo_waker_slots[i].seq = 0;
        }
    pthread_mutex_unlock(&fl_fifo_waker_mtx);
}

static void fl_fifo_ops_wait(void *ctx, struct fl_fifo_ring *r, uint32_t seq) {
    (void)ctx;
    unlock_guest();
    zx_futex_wait((const zx_futex_t *)&r->seq, (int32_t)seq, ZX_HANDLE_INVALID,
                  zx_deadline_after(100000000LL));
    lock_guest();
}

static void fl_fifo_ops_wake(void *ctx, struct fl_fifo_ring *r) {
    (void)ctx;
    (void)zx_futex_wake((const zx_futex_t *)&r->seq, 0x7fffffffu);
    liblinux_pal_sync_wakeup_trad(r, FL_FIFO_RECHECK, 0);
}

static void fl_fifo_ops_sigpipe(void *ctx) {
    (void)ctx;
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    // route_signal_info(code=0) takes the guest gate itself: drop ours first.
    unlock_guest();
    (void)fl_route_signal(FL_SIGNAL_PID, (int)pid, 13);
    lock_guest();
}

static const struct fl_fifo_ops FL_FIFO_RUNNER_OPS = {
    fl_fifo_ops_wait, fl_fifo_ops_wake, fl_fifo_ops_sigpipe
};

static unsigned fl_fifo_poll_query(void *file) {
    const struct fl_fifo_watch_ctx *c = file;
    return fl_fifo_core_mask(c->ring, c->fmode);
}

// Caller holds guest gate. Finds or creates the local mapping entry for f.
static struct fl_fifo_map_ent *fl_fifo_entry_for(const struct file *f, int create, int pin) {
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    for (unsigned i = 0; i < FL_FIFO_LOCAL_MAPS; ++i)
        if (fl_fifo_maps[i].used && fl_fifo_maps[i].pid == pid && fl_fifo_maps[i].node == f) {
            if (pin)
                fl_fifo_maps[i].refs++;
            return &fl_fifo_maps[i];
        }
    if (!create)
        return NULL;
    int idx = param_index(f);
    if (idx < 0 || !params[idx].vmo)
        return NULL;
    uint64_t vsz = 0;
    if (zx_vmo_get_size(params[idx].vmo, &vsz) || vsz < FL_FIFO_VMO_BYTES)
        return NULL;
    int slot = -1;
    for (unsigned i = 0; i < FL_FIFO_LOCAL_MAPS; ++i)
        if (!fl_fifo_maps[i].used) {
            slot = (int)i;
            break;
        }
    if (slot < 0) {
        for (unsigned i = 0; i < FL_FIFO_LOCAL_MAPS; ++i)
            if (!fl_fifo_maps[i].refs && fl_fifo_maps[i].ring && fl_fifo_maps[i].node->path[0]) {
                fl_fifo_waker_unregister(fl_fifo_maps[i].ring);
                zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)fl_fifo_maps[i].ring, FL_FIFO_VMO_BYTES);
                fl_fifo_maps[i].used = 0;
                fl_fifo_maps[i].ring = NULL;
                fl_fifo_live--;
                slot = (int)i;
                break;
            }
    }
    if (slot < 0)
        return NULL;
    uintptr_t addr = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, params[idx].vmo,
                    0, FL_FIFO_VMO_BYTES, &addr))
        return NULL;
    struct fl_fifo_map_ent *e = &fl_fifo_maps[slot];
    memset(e, 0, sizeof *e);
    e->used = 1;
    e->pid = pid;
    e->node = (struct file *)f;
    e->ring = (struct fl_fifo_ring *)addr;
    e->refs = pin ? 1u : 0u;
    fl_fifo_live++;
    return e;
}

// Free unlinked FIFO slots with no remaining descriptors and no pinned opens.
// Must run with guest gate and with all closing descriptors already cleared.
static void fifo_reap_slots(void) {
    if (!fl_fifo_live)
        return;
    for (unsigned i = 0; i < workspace_limit; ++i) {
        if (!params[i].fifo || params[i].path[0] || params[i].shared)
            continue;
        struct file *node = &params[i].file;
        int busy = 0;
        FOR_OPEN_FD(unsigned, fd, 0)
            if (handles[fd].file == node) {
                busy = 1;
                break;
            }
        if (busy)
            continue;
        for (unsigned k = 0; k < FL_FIFO_LOCAL_MAPS; ++k)
            if (fl_fifo_maps[k].used && fl_fifo_maps[k].node == node) {
                if (fl_fifo_maps[k].refs)
                    busy = 1;
                else {
                    if (fl_fifo_maps[k].ring) {
                        fl_fifo_waker_unregister(fl_fifo_maps[k].ring);
                        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)fl_fifo_maps[k].ring,
                                      FL_FIFO_VMO_BYTES);
                        fl_fifo_maps[k].ring = NULL;
                    }
                    fl_fifo_maps[k].used = 0;
                    fl_fifo_maps[k].node = NULL;
                    fl_fifo_live--;
                }
            }
        if (busy)
            continue;
        if (params[i].vmo) {
            zx_handle_close(params[i].vmo);
            params[i].vmo = 0;
        }
        struct workspace_usage *u = &usage[params[i].pool];
        if (u->files)
            u->files--;
        memset(&params[i], 0, sizeof params[i]);
        if (i < available_slot)
            available_slot = i;
    }
}

// Called inside close_fd before release_description/fd_clear.
static void fifo_on_close_pre(int fd) {
    const struct file *f = handles[fd].file;
    if (!f || (f->mode >> 12) != 1)
        return;
    int pi = param_index(f);
    if (pi < 0 || !params[pi].fifo)
        return;
    int last_alias = poll_alias(fd) < 0;
    unsigned flags = file_status(fd);
    if (handles[fd].watch)
        fl_socket_watch_detach(&handles[fd].watch);
    if (handles[fd].fifo_ctx) {
        free(handles[fd].fifo_ctx);
        handles[fd].fifo_ctx = NULL;
    }
    struct fl_fifo_map_ent *e = fl_fifo_entry_for((struct file *)f, 0, 0);
    if (!(flags & OA_PATH) && e) {
        if (last_alias && e->ring)
            fl_fifo_core_close(e->ring, &FL_FIFO_RUNNER_OPS, NULL, fl_fifo_fmode(flags));
        if (e->refs)
            e->refs--;
    }
}

static int fl_fifo_import_if_magic(const struct hub_wsfile *info, zx_handle_t vmo) {
    uint32_t magic = 0;
    return info && vmo && info->size == FL_FIFO_VMO_BYTES &&
           !zx_vmo_read(vmo, &magic, 0, sizeof magic) && magic == FL_FIFO_MAGIC;
}

static int fl_fifo_install_imported(struct file *f, unsigned idx, const struct hub_wsfile *info,
                                    zx_handle_t vmo) {
    zx_handle_t old = params[idx].vmo;
    params[idx].vmo = vmo;
    if (old)
        zx_handle_close(old);
    f->mode = 0010000u | (info->mode & 07777u);
    workspace_size(f, 0);
    params[idx].uid = info->uid;
    params[idx].gid = info->gid;
    params[idx].fifo = 1;
    params[idx].ws_shared = 0;
    params[idx].private_file = 0;
    memcpy(params[idx].label, info->label, sizeof params[idx].label);
    params[idx].label[sizeof params[idx].label - 1] = 0;
    return 1;
}

static long fifo_mknod(const char *path, unsigned mode) {
    if ((mode & 0170000u) != 0010000u)
        return -ENOSYS;
    if (!path || path[0] != '/' || strlen(path) >= 512)
        return -ENAMETOOLONG;
    if (!strncmp(path, "/dev/__parameters__/", 20) ||
        (strncmp(path, "/dev/", 5) && !storage_child(path) && strncmp(path, "/tmp/", 5)))
        return -EROFS;
    if (lookup_link(path) || lookup(path) || workspace(path, 0))
        return -EEXIST;

    char parent[512];
    strcpy(parent, path);
    char *slash = strrchr(parent, '/');
    if (!slash)
        return -ENOENT;
    if (slash == parent)
        parent[1] = 0;
    else
        *slash = 0;
    int prc = storage_child(path) ? storage_parent(path) : 0;
    if (prc)
        return prc;
    const struct file *dir = lookup(parent);
    if (!dir)
        dir = workspace(parent, 0);
    if (!dir && storage_tree(parent))
        dir = import_dir(parent);
    if (!dir)
        return -ENOENT;
    if ((dir->mode >> 12) != 4)
        return -ENOTDIR;
    int rc = access_mode(dir, 2, 0x200); // path already restricted to writable tmpfs/dev/storage trees
    if (rc)
        return rc;

    struct hub_wsfile existing_info;
    zx_handle_t existing_vmo = 0;
    if (hub_wsfile_lookup(path, &existing_info, &existing_vmo)) {
        if (existing_vmo)
            zx_handle_close(existing_vmo);
        return -EEXIST;
    }
    if (existing_vmo)
        zx_handle_close(existing_vmo);

    zx_handle_t vmo = 0;
    if (zx_vmo_create(FL_FIFO_VMO_BYTES, 0, &vmo))
        return -ENOMEM;
    uintptr_t addr = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0,
                    FL_FIFO_VMO_BYTES, &addr)) {
        zx_handle_close(vmo);
        return -ENOMEM;
    }
    fl_fifo_core_init((struct fl_fifo_ring *)addr);
    zx_vmar_unmap(zx_vmar_root_self(), addr, FL_FIFO_VMO_BYTES);

    struct file *f = workspace_result(path, 1, &rc);
    if (!f) {
        zx_handle_close(vmo);
        return rc ? rc : -ENOSPC;
    }
    int idx = param_index(f);
    zx_handle_t old = params[idx].vmo;
    params[idx].vmo = vmo;
    if (old)
        zx_handle_close(old);
    unsigned perm = guest_creation_mode(mode & 07777u);
    f->mode = 0010000u | perm;
    workspace_size(f, 0);
    params[idx].fifo = 1;
    params[idx].ws_shared = 0;
    params[idx].private_file = 1;
    int dpi = param_index(workspace(parent, 0));
    if (dpi >= 0 && params[dpi].label[0]) {
        memcpy(params[idx].label, params[dpi].label, sizeof params[idx].label);
        params[idx].label[sizeof params[idx].label - 1] = 0;
    }
    (void)workspace_created(f);
    notify_change(f, I_CREATE, 0);

    struct hub_wsfile info = {.mode = 0100000u | perm, .uid = params[idx].uid,
                              .gid = params[idx].gid, .size = FL_FIFO_VMO_BYTES};
    (void)hub_wsfile_publish(path, vmo, &info);
    return 0;
}

static long fifo_open_file(const struct file *file, unsigned flags, int trailing_slash) {
    if (flags & OA_PATH) {
        int i = fd_find(3, 0);
        if ((unsigned)i >= guest_nofile_limit() || handles[i].file)
            return -EMFILE;
        fd_set_file((unsigned)i, file);
        handles[i].flags = flags & (OA_PATH | OA_NOFOLLOW | OA_DIR | 0x80000u);
        handles[i].cloexec = (flags & 0x80000u) ? 1 : 0;
        handles[i].pos = 0;
        return i;
    }
    if (trailing_slash || (flags & 0x10000u))
        return -ENOTDIR;
    if ((flags & 192u) == 192u)
        return -EEXIST;
    unsigned acc = flags & 3u;
    if (acc == 3u)
        return -EINVAL;
    unsigned want = acc == 0 ? 4 : acc == 1 ? 2 : 6;
    int rc = access_node(file, want, 0x200);
    if (rc)
        return rc;

    struct fl_fifo_map_ent *e = fl_fifo_entry_for(file, 1, 1); // pinned across gate drops
    if (!e || !e->ring)
        return -EIO;
    struct fl_fifo_ring *ring = e->ring;
    unsigned fmode = 0;
    rc = fl_fifo_core_open(ring, &FL_FIFO_RUNNER_OPS, NULL, flags, &fmode);
    if (rc) {
        e->refs--;
        return rc;
    }

    struct fl_fifo_watch_ctx *ctx = malloc(sizeof *ctx);
    if (!ctx) {
        fl_fifo_core_close(ring, &FL_FIFO_RUNNER_OPS, NULL, fmode);
        e->refs--;
        return -ENOMEM;
    }
    ctx->ring = ring;
    ctx->fmode = fmode;

    int i = fd_find(3, 0);
    if ((unsigned)i >= guest_nofile_limit() || handles[i].file) {
        free(ctx);
        fl_fifo_core_close(ring, &FL_FIFO_RUNNER_OPS, NULL, fmode);
        e->refs--;
        return -EMFILE;
    }
    fd_set_file((unsigned)i, file);
    handles[i].flags = flags & 0x37fc03u;
    handles[i].cloexec = (flags & 0x80000u) ? 1 : 0;
    handles[i].pos = 0;
    handles[i].fifo_ctx = ctx;
    if (fl_socket_watch_attach(&handles[i].watch, ring, ctx, fl_fifo_poll_query)) {
        // close_fd runs fifo_on_close_pre once (balances refs and open counts).
        close_fd(i);
        return -ENOMEM;
    }
    fl_fifo_waker_register(ring);
    return i;
}

static long fifo_dup_desc(int fd, int target, int exact, int cloexec) {
    const struct file *file = by_fd(fd);
    if (!file)
        return -EBADF;
    if (exact && target == fd)
        return -EINVAL;
    unsigned limit = guest_nofile_limit();
    if (target < 0 || (unsigned)target >= limit)
        return exact ? -EBADF : -EINVAL;
    if (!exact) {
        while (target < 3 && (unsigned)target < limit && descriptor_occupied(target))
            ++target;
        target = (int)fd_find((unsigned)target, 0);
        if ((unsigned)target >= limit)
            return -EMFILE;
    }
    int is_path = !!(handles[fd].flags & OA_PATH);
    struct fl_fifo_map_ent *e = NULL;
    struct fl_fifo_watch_ctx *ctx = NULL;
    if (!is_path) {
        e = fl_fifo_entry_for((struct file *)file, 1, 1); // pinned for the new fd
        if (!e || !e->ring)
            return -EIO;
        ctx = malloc(sizeof *ctx);
        if (!ctx) {
            e->refs--;
            return -ENOMEM;
        }
        ctx->ring = e->ring;
        ctx->fmode = fl_fifo_fmode(file_status(fd) & 3u);
    }
    if (handles[target].file)
        close_fd(target);
    owner[target] = owner[fd] = description(fd) + 1;
    fd_set_file((unsigned)target, file);
    handles[target].flags = file_status(fd);
    handles[target].cloexec = cloexec ? 1 : 0;
    handles[target].pos = handles[description(fd)].pos;
    if (is_path)
        return target;
    handles[target].fifo_ctx = ctx;
    if (fl_socket_watch_attach(&handles[target].watch, e->ring, ctx, fl_fifo_poll_query)) {
        handles[target].fifo_ctx = NULL;
        close_fd(target); // balances refs; last_alias false since fd still open
        return -ENOMEM;
    }
    fl_fifo_waker_register(e->ring);
    return target;
}

static void fl_fifo_user_step(size_t nvec, const struct vector *v, size_t *vi, size_t *vo, size_t adv) {
    while (adv) {
        if (*vi >= nvec)
            return;
        size_t room = v[*vi].len - *vo;
        size_t step = adv < room ? adv : room;
        *vo += step;
        adv -= step;
        if (*vo == v[*vi].len) {
            ++*vi;
            *vo = 0;
        }
    }
}

static long fifo_fd_dispatch(long nr, unsigned fd, const struct file *file, uint64_t *x) {
    if (!file || (file->mode >> 12) != 1)
        return -ENOSYS;
    int pi = param_index(file);
    if (pi < 0 || !params[pi].fifo)
        return -ENOSYS;
    unsigned flags = file_status(fd);
    unsigned acc = flags & 3u;
    int nonblock = !!(flags & FL_FIFO_NONBLOCK);

    switch (nr) {
    case FL_read:
    case FL_readv: {
        if (flags & OA_PATH || acc == 1u || acc == 3u)
            return -EBADF;
        size_t nbytes = x[2] > 0x7ffff000UL ? 0x7ffff000UL : (size_t)x[2];
        struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
        size_t nvec;
        if (nr == FL_readv) {
            int rc = import_io_vectors(&list, x[1], x[2]);
            if (rc)
                return rc;
            nvec = x[2];
        } else {
            list.small[0] = (struct vector){(uint64_t)x[1], nbytes};
            list.v = list.small;
            list.bytes = nbytes;
            nvec = 1;
        }
        struct fl_fifo_map_ent *e = fl_fifo_entry_for((struct file *)file, 0, 0);
        if (!e || !e->ring)
            return -EBADF;
        struct fl_fifo_ring *ring = e->ring;
        unsigned char buf[FL_FIFO_CHUNK];
        size_t done = 0, vi = 0, vo = 0;
        while (vi < nvec && done < list.bytes) {
            size_t seg = list.v[vi].len - vo;
            if (!seg) {
                vi++;
                vo = 0;
                continue;
            }
            size_t want = seg < FL_FIFO_CHUNK ? seg : FL_FIFO_CHUNK;
            long n = fl_fifo_core_read_chunk(ring, &FL_FIFO_RUNNER_OPS, NULL, buf, want, nonblock);
            if (n <= 0) {
                if (n < 0)
                    return done ? (long)done : n;
                return (long)done;
            }
            if (__arch_copy_to_user((void *)(uintptr_t)(list.v[vi].ptr + vo), buf, (size_t)n))
                return done ? (long)done : -EFAULT;
            done += (size_t)n;
            fl_fifo_user_step(nvec, list.v, &vi, &vo, (size_t)n);
        }
        return (long)done;
    }
    case FL_write:
    case FL_writev: {
        if (flags & OA_PATH || acc == 0u || acc == 3u)
            return -EBADF;
        if (nr == FL_write && x[2] > INT64_MAX)
            return -EINVAL;
        size_t nbytes = x[2] > 0x7ffff000UL ? 0x7ffff000UL : (size_t)x[2];
        struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
        size_t nvec;
        if (nr == FL_writev) {
            int rc = import_io_vectors(&list, x[1], x[2]);
            if (rc)
                return rc;
            nvec = x[2];
        } else {
            list.small[0] = (struct vector){(uint64_t)x[1], nbytes};
            list.v = list.small;
            list.bytes = nbytes;
            nvec = 1;
        }
        struct fl_fifo_map_ent *e = fl_fifo_entry_for((struct file *)file, 0, 0);
        if (!e || !e->ring)
            return -EBADF;
        struct fl_fifo_ring *ring = e->ring;
        unsigned char buf[FL_FIFO_CHUNK];
        size_t total = list.bytes, done = 0, vi = 0, vo = 0;
        int all_atomic = total <= FL_FIFO_CHUNK;

        if (all_atomic) {
            // Gather <= PIPE_BUF before ring lock so the whole write is atomic.
            size_t g = 0;
            for (size_t i = 0; i < nvec && g < total; ++i) {
                size_t chunk = list.v[i].len;
                if (chunk > total - g)
                    chunk = total - g;
                if (chunk && __arch_copy_from_user(buf + g, (const void *)(uintptr_t)list.v[i].ptr, chunk))
                    return -EFAULT;
                g += chunk;
            }
            if (!total)
                return 0;
            long w = fl_fifo_core_write_chunk(ring, &FL_FIFO_RUNNER_OPS, NULL, buf, total, 1, nonblock);
            return w < 0 ? w : total;
        }
        while (vi < nvec && done < total) {
            size_t seg = list.v[vi].len - vo;
            if (!seg) {
                vi++;
                vo = 0;
                continue;
            }
            size_t want = seg < FL_FIFO_CHUNK ? seg : FL_FIFO_CHUNK;
            if (__arch_copy_from_user(buf, (const void *)(uintptr_t)(list.v[vi].ptr + vo), want))
                return done ? (long)done : -EFAULT;
            long w = fl_fifo_core_write_chunk(ring, &FL_FIFO_RUNNER_OPS, NULL, buf, want, 0, nonblock);
            if (w <= 0)
                return w < 0 ? (done ? (long)done : w) : (long)done;
            done += (size_t)w;
            fl_fifo_user_step(nvec, list.v, &vi, &vo, (size_t)w);
        }
        return (long)done;
    }
    case FL_pread64:
    case FL_pwrite64:
    case FL_preadv:
    case FL_pwritev:
    case FL_lseek:
        return -ESPIPE;
    case FL_ftruncate:
    case FL_fallocate:
    case FL_fsync:
    case FL_fdatasync:
        return -EINVAL;
    case FL_getdents64:
        return -ENOTDIR;
    case FL_dup:
        return fifo_dup_desc((int)fd, 0, 0, 0);
    case FL_dup3:
        if (x[2] & ~0x80000ULL || x[1] > 0x7fffffffULL)
            return -EINVAL;
        return fifo_dup_desc((int)fd, (int)x[1], 1, !!(x[2] & 0x80000u));
    case FL_fcntl:
        switch (x[1]) {
        case 0:
        case 1030:
            if (x[2] > 0x7fffffffULL)
                return -EINVAL;
            return fifo_dup_desc((int)fd, (int)x[2], 0, x[1] == 1030);
        case 1:
            return !!handles[fd].cloexec;
        case 2:
            handles[fd].cloexec = x[2] & 1;
            return 0;
        case 3:
            return (long)flags;
        case 4:
            return change_fd_flags(fd, 0xc00, x[2]);
        case 5: case 6: case 7:
        case 36: case 37: case 38:
            // Internal sentinel: event_call forwards these to guest_record_lock
            // with the same ownership, conflict and close handling as files.
            return -ENOSYS;
        case 1031: // F_SETPIPE_SZ
        case 1032: { // F_GETPIPE_SZ (the third register is unspecified)
            if (flags & OA_PATH)
                return -EBADF;
            struct fl_fifo_map_ent *e = fl_fifo_entry_for(file, 0, 0);
            if (!e || !e->ring)
                return -EBADF;
            return x[1] == 1032 ? (long)atomic_load(&e->ring->capacity) :
                fl_fifo_resize(e->ring, &FL_FIFO_RUNNER_OPS, NULL, x[2]);
        }
        default:
            return -EINVAL;
        }
    case FL_ioctl: {
        if (x[1] != 0x541bu) // FIONREAD
            return -ENOTTY;
        struct fl_fifo_map_ent *e = fl_fifo_entry_for((struct file *)file, 0, 0);
        if (!e || !e->ring)
            return -EBADF;
        int bytes = (int)atomic_load_explicit(&e->ring->count, memory_order_relaxed);
        return copyout(x[2], &bytes, sizeof bytes) < 0 ? -EFAULT : 0;
    }
    default:
        return -ENOSYS;
    }
}

// Non-static helpers used by the optional spawn-pipe.inc fork-fd patch.
int fl_fifo_is_node(const struct file *f) {
    if (!f || (f->mode >> 12) != 1)
        return 0;
    int pi = param_index(f);
    return pi >= 0 && params[pi].fifo;
}

// Restore one inherited named FIFO fd into target without blocking open.
// leader == target creates a fresh local open description on the shared ring;
// leader != target dups the already-restored leader description so dup/fork
// share one description and only the last close releases reader/writer slots.
static int fl_fifo_fork_restore_inner(unsigned target, unsigned leader, unsigned flags,
                                      unsigned cloexec, const char *path) {
    if (target >= MAXFD || leader > target || leader >= MAXFD || !path || path[0] != '/' ||
        strlen(path) >= 512)
        return -EINVAL;
    if (leader != target) {
        if (!handles[leader].file || !fl_fifo_is_node(handles[leader].file))
            return -ENOENT;
        int rfd = fifo_dup_desc((int)leader, (int)target, 1, cloexec);
        if (rfd < 0)
            return rfd;
        handles[rfd].flags = file_status((unsigned)leader);
        handles[rfd].cloexec = cloexec ? 1 : 0;
        return 0;
    }
    struct file *wf = workspace(path, 0);
    if (!wf || !fl_fifo_is_node(wf))
        wf = import_wsfile(path);
    if (!wf || !fl_fifo_is_node(wf))
        return -ENOENT;
    int tfd = (int)fifo_open_file(wf, (flags & 3u) | FL_FIFO_NONBLOCK, 0);
    if (tfd < 0)
        return tfd;
    if ((unsigned)tfd != target) {
        int moved = fifo_dup_desc(tfd, (int)target, 1, cloexec);
        close_fd(tfd); // alias closed: last_alias is false, ring counts preserved
        if (moved < 0)
            return moved;
    }
    handles[target].flags = flags & 0x37fc03u;
    handles[target].cloexec = cloexec ? 1 : 0;
    handles[target].pos = 0;
    return 0;
}

int fl_fifo_fork_restore_one(unsigned target, unsigned leader, unsigned flags,
                             unsigned cloexec, const char *path) {
    fl_fifo_no_waker_thread = 1; // fork child is single-threaded during fd restore
    int rc = fl_fifo_fork_restore_inner(target, leader, flags, cloexec, path);
    fl_fifo_no_waker_thread = 0;
    return rc;
}
