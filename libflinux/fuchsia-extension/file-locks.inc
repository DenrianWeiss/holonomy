// SPDX-License-Identifier: GPL-2.0-only
// Huawei 6.6 fs/locks.c flock64_to_posix_lock, fcntl_{get,set}lk,
// locks_remove_posix and locks_remove_file. Like Starnix RecordLockCommand,
// distinguish the descriptor table from each open file description.
// Local POSIX owners are positive TGIDs. Shared inodes use the hub.
// OFD owners are complemented descriptor leaders and never escape to ABI.
struct lock_waiter {
    struct lock_waiter *next;
    const struct file *file;
    int fd, closed;
    zx_handle_t changed;
};
static struct lock_waiter *lock_waiters;
static void wake_locks(const struct file *file, int closing) {
    for (struct lock_waiter *w = lock_waiters; w; w = w->next) {
        if (w->file != file)
            continue;
        if (closing == w->fd)
            w->closed = 1;
        zx_object_signal(w->changed, 0, ZX_USER_SIGNAL_0);
    }
}
static void close_file_locks(int fd, const struct file *file) {
    int pi = file ? param_index(file) : -1;
    if (pi >= 0 && params[pi].ws_shared && params[pi].vmo) {
        struct hub_range all = {.last = INT64_MAX, .type = 2};
        if (params[pi].ws_locked && !hub_ws_lock(params[pi].vmo, &all))
            params[pi].ws_locked = 0;
        if (handles[fd].ws_ofd) {
            all.description = handles[fd].ws_ofd;
            hub_ws_lock(params[pi].vmo, &all);
        }
    }
    if (record_locks.count && file) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        struct record_lock all = {file, 0, INT64_MAX, 2, (int)pid};
        update_ranges(&record_locks, all);
        // release_description already transferred surviving OFD owners.
        all.owner = ~fd;
        update_ranges(&record_locks, all);
    }
    wake_locks(file, fd);
}
static int wait_for_lock(int fd, const struct file *file, int remote) {
    struct lock_waiter w = {.file = file, .fd = fd, .next = lock_waiters};
    if (zx_event_create(0, &w.changed))
        return -ENOMEM;
    zx_handle_t signal;
    int rc = fl_poll_begin(0, 0, 0, &signal);
    if (!rc) {
        lock_waiters = &w;
        zx_wait_item_t events[] = {{w.changed, ZX_USER_SIGNAL_0, 0}, {signal, ZX_USER_SIGNAL_0, 0}};
        guest_wait_unlock();
        // A remote unlock has no local event. Retry interruptibly without
        // holding the guest gate or blocking the registry server.
        int status = zx_object_wait_many(events, 2, remote ? zx_clock_get_monotonic() + 10000000 :
                                                       ZX_TIME_INFINITE);
        if (remote && status == ZX_ERR_TIMED_OUT)
            status = 0;
        guest_wait_lock();
        struct lock_waiter **p = &lock_waiters;
        while (*p != &w)
            p = &(*p)->next;
        *p = w.next;
        rc = fl_poll_end(w.closed ? -EBADF : status ? -EIO : fl_poll_interrupted() ? -EINTR : 0);
    }
    zx_handle_close(w.changed);
    return rc;
}
static long guest_flock(int fd, const struct file *file, unsigned flags) {
    if (!file || (handles[description(fd)].flags & 0x200000))
        return -EBADF;
    unsigned op = flags & ~4u;
    if (op != 1 && op != 2 && op != 8)
        return -EINVAL;
    unsigned leader = description(fd);
    if (handles[leader].flock_mode == op)
        return 0;
    // Converting an existing flock drops the old lock before waiting.
    if (handles[leader].flock_mode) {
        handles[leader].flock_mode = 0;
        wake_locks(file, -1);
    }
    if (op == 8)
        return 0;
    for (;;) {
        leader = description(fd);
        int blocked = 0;
        FOR_OPEN_FD(unsigned, i, 0) {
            if (i != leader && handles[i].file == file && handles[i].flock_mode &&
                (op == 2 || handles[i].flock_mode == 2)) {
                blocked = 1;
                break;
            }
        }
        if (!blocked) {
            handles[leader].flock_mode = op;
            return 0;
        }
        if (flags & 4)
            return -EAGAIN;
        int rc = wait_for_lock(fd, file, 0);
        if (rc)
            return rc;
    }
}
struct fl_lock64 {
    int16_t type, whence;
    int64_t start, len;
    int32_t pid;
};
_Static_assert(sizeof(struct fl_lock64) == 32, "arm64 flock");
static long guest_record_lock(int fd, const struct file *file, unsigned cmd, uintptr_t ptr) {
    int ofd = cmd >= 36;
    if (ofd)
        cmd -= 31;
    unsigned flags = handles[description(fd)].flags;
    if (flags & 0x200000)
        return -EBADF;
    struct fl_lock64 lock;
    if (__arch_copy_from_user(&lock, (void *)ptr, sizeof lock))
        return -EFAULT;
    if ((ofd && lock.pid) || lock.whence < 0 || lock.whence > 2 ||
        lock.type < 0 || lock.type > 2 || (cmd == 5 && lock.type == 2))
        return -EINVAL;
    if (!mutable_node(file) && !backing(file))
        return -EROFS;
    int pi = param_index(file);
    int remote = pi >= 0 && params[pi].ws_shared && !params[pi].fifo;
    if (remote && lock.whence == 2)
        ws_shared_refresh((struct file *)file);
    int64_t base = lock.whence == 2 ? file->size : lock.whence == 1 ? desc_pos_load(fd) : 0;
    int64_t start, last = INT64_MAX;
    if (__builtin_add_overflow(base, lock.start, &start))
        return -EOVERFLOW;
    if (start < 0)
        return -EINVAL;
    if (lock.len < 0) {
        last = start - 1;
        start += lock.len;
        if (start < 0)
            return -EINVAL;
    } else if (lock.len && __builtin_add_overflow(start, lock.len - 1, &last))
        return -EOVERFLOW;
    if (cmd != 5 && ((lock.type == 1 && !(flags & 3)) || (lock.type == 0 && (flags & 3) == 1)))
        return -EBADF;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    for (;;) {
        if (remote) {
            static unsigned serial;
            unsigned *key = &handles[description(fd)].ws_ofd;
            if (ofd && !*key) {
                if (!++serial)
                    ++serial;
                *key = serial;
            }
            struct hub_range q = {.first = start, .last = last, .type = lock.type,
                                  .description = ofd ? *key : 0, .query = cmd == 5};
            int rc = hub_ws_lock(params[pi].vmo, &q);
            if (start == 128 && last == 128 && file->path && strstr(file->path, "-shm")) {
                static unsigned attempts;
                unsigned n = ++attempts;
                if (n <= 48 || !(n & (n - 1))) {
                    zx_info_handle_basic_t info = {0};
                    zx_object_get_info(params[pi].vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL);
                    char line[144];
                    snprintf(line, sizeof line, "FL_WS_DMS pid=%u fd=%d koid=%lu cmd=%u type=%d rc=%d n=%u\n",
                             pid, fd, (unsigned long)info.koid, cmd, lock.type, rc, n);
                    zx_debug_write(line, strlen(line));
                }
            }
            if (rc == -EAGAIN && cmd == 7) {
                rc = wait_for_lock(fd, file, 1);
                if (!rc)
                    continue;
            }
            if (rc)
                return rc;
            if (cmd == 5) {
                lock.type = q.type;
                if (q.type != 2) {
                    lock.whence = 0;
                    lock.start = q.first;
                    lock.len = q.last == INT64_MAX ? 0 : q.last - q.first + 1;
                    lock.pid = q.pid;
                }
                return copyout(ptr, &lock, sizeof lock) < 0 ? -EFAULT : 0;
            }
            if (!ofd && lock.type != 2)
                params[pi].ws_locked = 1;
            wake_locks(file, -1);
            return 0;
        }
        int owner_id = ofd ? ~(int)description(fd) : (int)pid;
        struct record_lock req = {file, start, last, lock.type, owner_id};
        if (cmd == 5) {
            const struct record_lock *other = conflict(&record_locks, req);
            if (other) {
                lock.type = other->type;
                lock.whence = 0;
                lock.start = other->first;
                lock.len = other->last == INT64_MAX ? 0 : other->last - other->first + 1;
                lock.pid = other->owner < 0 ? -1 : other->owner;
            } else
                lock.type = 2;
            return copyout(ptr, &lock, sizeof lock) < 0 ? -EFAULT : 0;
        }
        int rc = update_ranges(&record_locks, req);
        if (!rc)
            wake_locks(file, -1);
        if (rc != -EAGAIN || cmd != 7)
            return rc;
        rc = wait_for_lock(fd, file, 0);
        if (rc)
            return rc;
    }
}
