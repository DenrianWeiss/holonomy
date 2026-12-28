// Prototype for the shared sysctl max_user_watches limiter (procfs-ext).
uint32_t fl_proc_max_user_watches(void);
// Per-runner watches over the guest file table. No host paths or host fds.
// Protected by the guest gate, including readiness changes and remove/close.
#include <stdlib.h>
enum {
    I_ACCESS = 1, I_MODIFY = 2, I_ATTRIB = 4, I_CLOSE_WRITE = 8, I_CLOSE_READ = 16,
    I_OPEN = 32, I_MOVED_FROM = 64, I_MOVED_TO = 128, I_CREATE = 256, I_DELETE = 512,
    I_DELETE_SELF = 1024, I_MOVE_SELF = 2048, I_OVERFLOW = 0x4000, I_IGNORED = 0x8000,
    I_ISDIR = 0x40000000, I_ONESHOT = 0x80000000u, I_QUEUE = 64
};
#include "fanotify.inc"
static const struct file notify_node = {"anon_inode:inotify", NULL, 0, 0};
struct notify_record {
    int wd;
    uint32_t mask, cookie, size;
    char name[512];
};
struct notify_watch {
    const struct file *node;
    unsigned mask;
    int wd;
};
struct notify_queue {
    struct notify_queue *next;
    int fd;
    unsigned uid, start, count, sequence, interest;
    struct notify_watch watches[64];
    struct notify_record events[I_QUEUE];
};
// Mutations are rare compared with access events during package scans.
// Recompute on removal so overlapping watches retain their subscriptions.
static void notify_reindex(struct notify_queue *q) {
    q->interest = 0;
    for (unsigned i = 0; i < 64; ++i)
        if (q->watches[i].node)
            q->interest |= q->watches[i].mask;
}
static struct notify_queue *notify_list;
static uint32_t move_cookie;
static struct notify_queue **notify_slot(int fd) {
    struct notify_queue **slot = &notify_list;
    while (*slot && (*slot)->fd != fd)
        slot = &(*slot)->next;
    return slot;
}
static void notify_enqueue(struct notify_queue *q, int wd, unsigned mask, unsigned cookie,
                           const char *name) {
    if (q->count == I_QUEUE)
        return;
    // Merge only consecutive unread duplicates. Never lose a removal
    // marker or combine move events belonging to different rename pairs.
    if (q->count && !(mask & I_IGNORED)) {
        const struct notify_record *tail = &q->events[(q->start + q->count - 1) % I_QUEUE];
        if (tail->wd == wd && tail->mask == mask && tail->cookie == cookie &&
            (name ? tail->size && !strcmp(tail->name, name) : !tail->size))
            return;
    }
    if (q->count == I_QUEUE - 1) {
        wd = -1;
        mask = I_OVERFLOW;
        cookie = 0;
        name = NULL;
    }
    struct notify_record *e = &q->events[(q->start + q->count) % I_QUEUE];
    *e = (struct notify_record){.wd = wd, .mask = mask, .cookie = cookie};
    if (name) {
        size_t n = strlen(name) + 1;
        e->size = (n + 15) & ~15u;
        memcpy(e->name, name, n);
    }
    if (!q->count++)
        zx_object_signal(handles[q->fd].event, 0, ZX_USER_SIGNAL_0);
}
static void notify_change(const struct file *node, unsigned mask, unsigned cookie) {
    fan_change(node, mask);
    if (!notify_list || !node || !node->path || !node->path[0])
        return;
    struct notify_queue *q = notify_list;
    // IN_DELETE_SELF invalidates the watch even when it was not requested.
    while (q && !(mask & (q->interest | I_DELETE_SELF)))
        q = q->next;
    if (!q)
        return;
    const char *slash = strrchr(node->path, '/');
    if (!slash)
        return;
    size_t parent = slash == node->path ? 1 : (size_t)(slash - node->path);
    for (; q; q = q->next) {
        if (!(mask & (q->interest | I_DELETE_SELF)))
            continue;
        int removed = 0;
        for (unsigned j = 0; j < 64; j++) {
            struct notify_watch *w = &q->watches[j];
            if (!w->node || !(mask & (w->mask | I_DELETE_SELF)))
                continue;
            int self = w->node == node;
            if (self && (mask & (I_CREATE | I_DELETE | I_MOVED_FROM | I_MOVED_TO)))
                continue;
            if (!self && ((mask & (I_DELETE_SELF | I_MOVE_SELF)) || w->node->mode >> 12 != 4 ||
                          strlen(w->node->path) != parent || memcmp(w->node->path, node->path, parent)))
                continue;
            if (mask & w->mask) {
                unsigned type = (node->mode >> 12) == 4 && mask != I_DELETE_SELF ? I_ISDIR : 0;
                notify_enqueue(q, w->wd, mask | type, cookie, self ? NULL : slash + 1);
            }
            if ((self && mask == I_DELETE_SELF) || ((mask & w->mask) && (w->mask & I_ONESHOT))) {
                notify_enqueue(q, w->wd, I_IGNORED, 0, NULL);
                w->node = NULL;
                removed = 1;
            }
        }
        if (removed)
            notify_reindex(q);
    }
}
static void notify_close(int fd) {
    if (handles[fd].file == &fan_node) {
        fan_close(fd);
        return;
    }
    if (!notify_list && !(fl_fanotify_mask() & (I_CLOSE_READ | I_CLOSE_WRITE)))
        return;
    if (handles[fd].file == &notify_node) {
        if (description(fd) != (unsigned)fd)
            return;
        struct notify_queue **slot = notify_slot(fd), *q = *slot;
        int alias = poll_alias(fd);
        if (alias >= 0) {
            q->fd = alias;
            return;
        }
        *slot = q->next;
        free(q);
    } else if (handles[fd].file && (handles[fd].file->mode >> 12) >= 4 &&
               poll_alias(fd) < 0 && !(handles[fd].flags & 0x200000)) {
        notify_change(handles[fd].file, (handles[fd].flags & 3) ? I_CLOSE_WRITE : I_CLOSE_READ, 0);
    }
}
static long notify_call(long nr, uint64_t *x) {
    if (nr == FL_inotify_init1) {
        if (x[0] & ~0x80800UL)
            return -22;
        int fd = 3;
        int limit = (int)guest_nofile_limit();
        fd = fd_find(fd, 0);
        if (fd >= limit)
            return -24;
        struct notify_queue *q = calloc(1, sizeof *q);
        if (!q)
            return -12;
        if (zx_event_create(0, &handles[fd].event)) {
            free(q);
            return -12;
        }
        q->next = notify_list;
        q->fd = fd;
        unsigned qpid, quid, qgid;
        guest_ids(&qpid, &quid, &qgid);
        q->uid = quid;
        notify_list = q;
        fd_set_file(fd, &notify_node);
        handles[fd].cloexec = x[0] & 0x80000;
        handles[fd].flags = x[0] & 0x800;
        return fd;
    }
    int fd = x[0];
    if (by_fd(fd) != &notify_node)
        return by_fd(fd) ? -22 : -9;
    struct notify_queue *q = *notify_slot(description(fd));
    if (!q)
        return -9;
    if (nr == FL_ioctl) {
        int bytes = 0;
        for (unsigned i = 0; i < q->count; ++i)
            bytes += 16 + q->events[(q->start + i) % I_QUEUE].size;
        return copyout(x[2], &bytes, sizeof bytes) < 0 ? -14 : 0;
    }
    if (nr == FL_inotify_add_watch) {
        unsigned mask = x[2];
        if (!(mask & 0xfff) || (mask & ~0xb7000fffu) || (mask & 0x30000000) == 0x30000000)
            return -22;
        char path[512];
        int rc = pathname(path, x[1]);
        if (!rc)
            rc = resolve_at(-100, path);
        int follow = !(mask & 0x2000000);
        if (!rc)
            rc = expand_links(path, follow);
        if (rc)
            return rc;
        const struct file *node = follow ? lookup(path) : lookup_link(path);
        if (!node && (storage_tree(path) || !strncmp(path, "/tmp/", 5)))
            node = workspace(path, 0);
        if (!node)
            return -2;
        if ((mask & 0x1000000) && (node->mode >> 12) != 4)
            return -20;
        struct notify_watch *empty = NULL;
        for (unsigned i = 0; i < 64; ++i) {
            struct notify_watch *w = &q->watches[i];
            if (!w->node)
                empty = w;
            if (w->node != node)
                continue;
            if (mask & 0x10000000)
                return -17;
            w->mask = (mask & 0x20000000) ? w->mask | mask : mask;
            notify_reindex(q);
            return w->wd;
        }
        if (!empty || q->sequence == INT32_MAX)
            return -28;
        uint32_t watch_limit = fl_proc_max_user_watches();
        size_t uid_watches = 0;
        for (struct notify_queue *it = notify_list; it; it = it->next) {
            if (it->uid != q->uid)
                continue;
            for (unsigned j = 0; j < 64; ++j)
                uid_watches += it->watches[j].node != NULL;
        }
        if (uid_watches >= watch_limit)
            return -28;
        *empty = (struct notify_watch){node, mask, ++q->sequence};
        q->interest |= mask;
        return empty->wd;
    }
    if (nr == FL_inotify_rm_watch) {
        for (unsigned i = 0; i < 64; ++i) {
            struct notify_watch *w = &q->watches[i];
            if (w->node && w->wd == (int)x[1]) {
                notify_enqueue(q, w->wd, I_IGNORED, 0, NULL);
                w->node = NULL;
                notify_reindex(q);
                return 0;
            }
        }
        return -22;
    }
    while (!q->count) {
        if (handles[description(fd)].flags & 0x800)
            return -11;
        zx_handle_t event = handles[fd].event;
        zx_handle_t interrupt = 0;
        int berr = fl_poll_begin(0, 0, 0, &interrupt);
        if (berr)
            return berr;
        zx_wait_item_t items[] = {{event, ZX_USER_SIGNAL_0, 0},
                                  {interrupt, ZX_USER_SIGNAL_0, 0}};
        guest_wait_unlock();
        int rc = zx_object_wait_many(items, 2, ZX_TIME_INFINITE);
        guest_wait_lock();
        int ready = !rc && (items[0].pending & ZX_USER_SIGNAL_0);
        int interrupted = !ready && fl_poll_interrupted();
        long wrc = handles[fd].event != event || *notify_slot(description(fd)) != q ? -9 :
                   ready ? 0 : interrupted ? -EINTR : rc ? -EIO : 0;
        wrc = fl_poll_end(wrc);
        if (wrc)
            return wrc;
    }
    size_t used = 0;
    while (q->count) {
        struct notify_record *e = &q->events[q->start];
        size_t bytes = 16 + e->size;
        if (bytes > x[2] - used)
            return used ? (long)used : -22;
        // Like Linux and Starnix, consume a record once it fits even if
        // copying it to userspace faults. Keep readiness in sync on error.
        q->start = (q->start + 1) % I_QUEUE;
        if (!--q->count)
            zx_object_signal(handles[fd].event, ZX_USER_SIGNAL_0, 0);
        if (x[1] + used < x[1] || copyout(x[1] + used, e, bytes) < 0)
            return -14;
        used += bytes;
    }
    return used;
}
