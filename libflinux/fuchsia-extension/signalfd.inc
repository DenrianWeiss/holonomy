// ARM64 signalfd4. Keep the pending set in the signal subsystem so reads
// compete with rt_sigtimedwait and the other descriptors for the same item.
static const struct file signal_node = {"anon_inode:[signalfd]", NULL, 0, 0};
static unsigned signal_fds, signal_high;
static int create_description_state(unsigned fd);
#define SIGNALFD_SHARED_MAGIC 0x53464434u // "SFD4"

// signalfd_ctx.sigmask belongs to the open description. The pending queues do
// not: Linux fork creates fresh private and shared_pending queues in the child.
// Use event_state.count for the mask and a per-runner event for readiness.
static uint64_t signal_fd_mask(unsigned fd) {
    unsigned lead = description(fd);
    return handles[lead].event_state ? atomic_load(&handles[lead].event_state->count) :
                                      handles[lead].counter;
}
static void signal_fd_set_mask(unsigned fd, uint64_t mask) {
    unsigned lead = description(fd);
    handles[lead].counter = mask;
    if (handles[lead].event_state)
        atomic_store(&handles[lead].event_state->count, mask);
}

static void signal_fd_duplicate(unsigned fd, unsigned target) {
    ++signal_fds;
    if (target >= signal_high)
        signal_high = target + 1;
    signal_reader[target] = signal_reader[description(fd)];
}

void fl_signalfd_refresh(void) {
    fl_poll_refresh();
    if (!signal_fds)
        return;
    for (unsigned i = fd_find(0, 1); i < signal_high; i = fd_find(i + 1, 1)) {
        if (handles[i].file != &signal_node || description(i) != i)
            continue;
        int ready = !!(fl_signal_pending(signal_reader[i]) & signal_fd_mask(i));
        zx_object_signal(handles[i].event, ready ? 0 : ZX_USER_SIGNAL_0,
                         ready ? ZX_USER_SIGNAL_0 : 0);
    }
}

static void signal_fd_close(int fd) {
    if (handles[fd].file == &signal_node) {
        --signal_fds;
        if (description(fd) == (unsigned)fd) {
            FOR_OPEN_FD(int, i, 0)
                if (i != fd && description(i) == (unsigned)fd) {
                    signal_reader[i] = signal_reader[fd];
                    break;
                }
        }
        signal_reader[fd] = 0;
        // Also wake a blocking reader whose descriptor is being closed.
        // An alias shares this event. Do not assert readiness on a
        // surviving alias for a close alone. Its local wait is canceled
        // by zx_handle_close on this descriptor.
        if (!owner[fd])
            zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_0);
    }
}

static long signal_fd_open(uint64_t *x) {
    int fd = x[0];
    uint64_t mask;
    if (x[2] != sizeof mask || (x[3] & ~(0x80000UL | 0x800UL)))
        return -22;
    if (__arch_copy_from_user(&mask, (void *)x[1], sizeof mask))
        return -14;
    mask &= ~((1UL << 8) | (1UL << 18));
    if (fd != -1) {
        if (!by_fd(fd))
            return -9;
        if (by_fd(fd) != &signal_node)
            return -22;
    }
    if (mask & (1UL << 16)) {
        int rc = fl_signal_watch_children();
        if (rc)
            return rc;
    }
    if (fd == -1) {
        fd = new_socket(x[3]);
        if (fd < 0)
            return fd;
        fd_set_file(fd, &signal_node);
        signal_fds++;
        if ((unsigned)fd >= signal_high)
            signal_high = fd + 1;
    }
    signal_fd_set_mask(fd, mask);
    signal_reader[description(fd)] = fl_signal_reader();
    fl_signalfd_refresh();
    char line[96];
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    snprintf(line, sizeof line, "FL_SIGNALFD pid=%u fd=%d mask=%lx flags=%x\n",
             pid, fd, mask, handles[description(fd)].flags);
    zx_debug_write(line, strlen(line));
    return fd;
}

static long signal_fd_read(int fd, uintptr_t dst, size_t size) {
    if (size < 128)
        return -22;
    long done = 0;
    signal_reader[description(fd)] = fl_signal_reader();
    for (;;) {
        long rc = fl_signal_take(signal_fd_mask(fd), dst + done);
        if (rc > 0) {
            done += rc;
            size -= rc;
            if (size >= 128)
                continue;
        }
        fl_signalfd_refresh();
        if (done || rc != -11 || (file_status(fd) & 0x800))
            return done ? done : rc;
        zx_handle_t event = handles[fd].event;
        guest_wait_unlock();
        int status = zx_object_wait_one(event, ZX_USER_SIGNAL_0, ZX_TIME_INFINITE, NULL);
        guest_wait_lock();
        if (status || handles[fd].event != event)
            return -9;
    }
}

static int signal_fd_fork_prepare(unsigned fd) {
    if (fd >= MAXFD || handles[fd].file != &signal_node || description(fd) != fd)
        return -EINVAL;
    if (!handles[fd].event_state) {
        int rc = create_description_state(fd);
        if (rc)
            return rc;
        atomic_store(&handles[fd].event_state->count, handles[fd].counter);
        atomic_store(&handles[fd].event_state->flags, handles[fd].flags);
        atomic_store(&handles[fd].event_state->remaining, SIGNALFD_SHARED_MAGIC);
    }
    return atomic_load(&handles[fd].event_state->remaining) == SIGNALFD_SHARED_MAGIC ? 0 : -EINVAL;
}
