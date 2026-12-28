// SPDX-License-Identifier: GPL-2.0-only
#include <threads.h>
#include <liblinux/kmsg-ring.h>

struct kmsg_open {
    uint64_t next_seq;
    zx_handle_t ev;
    struct kmsg_open *global_next;
};

extern zx_handle_t fl_kmsg_event_handle;
extern struct fl_kmsg_ring *fl_kmsg_ring_map;

static struct kmsg_open *kmsg_opens;
static int kmsg_pump_started;

static int kmsg_node(const struct file *file) {
    return file && file->mode >> 12 == 2 && file->path && !strcmp(file->path, "/dev/kmsg");
}

static void kmsg_sync_ev(struct kmsg_open *ko) {
    int has = 0;
    if (fl_kmsg_ring_map) {
        uint64_t oldest = fl_kmsg_ring_oldest(fl_kmsg_ring_map);
        uint64_t next = fl_kmsg_ring_next(fl_kmsg_ring_map);
        has = ko->next_seq < oldest || ko->next_seq < next;
    }
    zx_object_signal(ko->ev, has ? 0 : ZX_USER_SIGNAL_0, has ? ZX_USER_SIGNAL_0 : 0);
}

static int kmsg_pump_main(void *arg) {
    (void)arg;
    for (;;) {
        if (fl_kmsg_event_handle) {
            zx_object_wait_one(fl_kmsg_event_handle, ZX_USER_SIGNAL_0,
                               zx_clock_get_monotonic() + 50000000LL, NULL);
            zx_object_signal(fl_kmsg_event_handle, ZX_USER_SIGNAL_0, 0);
        } else {
            zx_nanosleep(zx_clock_get_monotonic() + 50000000LL);
        }
        lock_guest();
        for (struct kmsg_open *ko = kmsg_opens; ko; ko = ko->global_next)
            kmsg_sync_ev(ko);
        unlock_guest();
    }
    return 0;
}

static struct kmsg_open *kmsg_ensure_open(int fd) {
    unsigned lead = description(fd);
    struct kmsg_open *ko = handles[lead].kmsg_open;
    if (ko)
        return ko;
    ko = calloc(1, sizeof *ko);
    if (!ko)
        return NULL;
    ko->next_seq = fl_kmsg_ring_map ? fl_kmsg_ring_oldest(fl_kmsg_ring_map) : 0;
    if (zx_event_create(0, &ko->ev)) {
        free(ko);
        return NULL;
    }
    ko->global_next = kmsg_opens;
    kmsg_opens = ko;
    handles[lead].kmsg_open = ko;
    kmsg_sync_ev(ko);
    if (!kmsg_pump_started && fl_kmsg_ring_map) {
        kmsg_pump_started = 1;
        thrd_t th;
        if (thrd_create(&th, kmsg_pump_main, NULL) == thrd_success)
            thrd_detach(th);
        else
            kmsg_pump_started = 0;
    }
    return ko;
}

static void kmsg_close_fd(int i) {
    if (poll_alias(i) >= 0)
        return;
    unsigned lead = description(i);
    struct kmsg_open *ko = handles[lead].kmsg_open;
    handles[lead].kmsg_open = NULL;
    if (!ko)
        return;
    struct kmsg_open **link = &kmsg_opens;
    while (*link && *link != ko)
        link = &(*link)->global_next;
    if (*link == ko)
        *link = ko->global_next;
    if (ko->ev)
        zx_handle_close(ko->ev);
    free(ko);
}

static int kmsg_poll(int fd, struct fl_poll_source *source) {
    struct kmsg_open *ko = kmsg_ensure_open(fd);
    if (!ko)
        return -ENOMEM;
    kmsg_sync_ev(ko);
    source->handle = ko->ev;
    source->read = ZX_USER_SIGNAL_0;
    return 0;
}

static long kmsg_read(unsigned fd, uintptr_t arg, size_t len) {
    struct kmsg_open *ko = kmsg_ensure_open(fd);
    if (!ko)
        return -ENOMEM;
    char tmp[FL_KMSG_FORMAT_MAX];
    for (;;) {
        unsigned flags = file_status(fd);
        uint64_t saved = ko->next_seq;
        long rc = fl_kmsg_read_step(fl_kmsg_ring_map, &ko->next_seq, flags, len, tmp);
        if (rc > 0) {
            if (copyout(arg, tmp, (size_t)rc) < 0) {
                ko->next_seq = saved;
                kmsg_sync_ev(ko);
                return -EFAULT;
            }
            kmsg_sync_ev(ko);
            return rc;
        }
        if (rc != -FL_KMSG_EAGAIN) {
            kmsg_sync_ev(ko);
            return rc;
        }
        kmsg_sync_ev(ko);
        if (flags & 0x800)
            return -EAGAIN;
        if (fl_poll_interrupted())
            return -EINTR;
        zx_handle_t ev = ko->ev;
        guest_wait_unlock();
        zx_object_wait_one(ev, ZX_USER_SIGNAL_0, zx_clock_get_monotonic() + 100000000LL, NULL);
        guest_wait_lock();
        if (!kmsg_node(by_fd(fd)) || handles[description(fd)].kmsg_open != ko)
            return -EBADF;
    }
}

static long kmsg_lseek(unsigned fd, uint64_t offset, uint64_t whence) {
    struct kmsg_open *ko = kmsg_ensure_open(fd);
    if (!ko)
        return -ENOMEM;
    long rc = fl_kmsg_lseek_step(fl_kmsg_ring_map, &ko->next_seq, (int64_t)offset, whence);
    kmsg_sync_ev(ko);
    return rc;
}

static long kmsg_write(unsigned fd, uintptr_t arg, size_t len) {
    if (!(file_status(fd) & 3))
        return -EBADF;
    char buf[4097];
    size_t n = len < 4096 ? len : 4096;
    if (n && __arch_copy_from_user(buf, (void *)arg, n))
        return -EFAULT;
    buf[n] = 0;
    if (fl_kmsg_ring_map) {
        size_t skip = 0;
        unsigned prio = fl_kmsg_parse_user(buf, n, &skip);
        if (!fl_kmsg_ring_append(fl_kmsg_ring_map, prio, 0, (uint64_t)zx_clock_get_monotonic(),
                                 buf + skip, n - skip, 0)) {
            if (fl_kmsg_event_handle)
                zx_object_signal(fl_kmsg_event_handle, 0, ZX_USER_SIGNAL_0);
            for (struct kmsg_open *p = kmsg_opens; p; p = p->global_next)
                kmsg_sync_ev(p);
        }
    }
    console_write(buf, n);
    pstore_console_append(buf, n);
    zx_debug_write("FL_KMSG ", 8);
    zx_debug_write(buf, n);
    zx_debug_write("\n", 1);
    return (long)n;
}

static long kmsg_call(int fd, long nr, uint64_t *x) {
    switch (nr) {
    case FL_read: return kmsg_read((unsigned)fd, x[1], x[2]);
    case FL_pread64: case FL_preadv: return -ESPIPE;
    case FL_write: return kmsg_write((unsigned)fd, x[1], x[2]);
    case FL_pwrite64: case FL_pwritev: return -ESPIPE;
    case FL_lseek: return kmsg_lseek((unsigned)fd, x[1], x[2]);
    default: return -ENOSYS;
    }
}
