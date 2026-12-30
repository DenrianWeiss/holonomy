#include "../ipc/virgl.h"
// Single guest FD namespace. Socket readiness uses a Zircon event for the
// listen queue, and the socket itself for an established connection.
#include "timerfd.inc"
#include "socket-shutdown.h"
#include "ipc28-sock-opts.inc"
static const struct file event_node = {"anon_inode:[eventfd]", NULL, 0, 0};
static const struct file socket_node = {"socket:", NULL, 0, 0140000};
// Huawei Linux 6.6 net/core/sock.c, arm64 liblinux build. The initial
// default and unprivileged maximum are the same before SO_*BUF doubling.
enum { socket_buffer_default = 212992, socket_buffer_max = 212992 };
static unsigned socket_buffer_size(unsigned val, int sending) {
    unsigned minimum = sending ? 4608 : 2304;
    unsigned size = 2 * (val > socket_buffer_max ? socket_buffer_max : val);
    return size < minimum ? minimum : size;
}
// Huawei 6.6 net/core/sock.c uses one timeout per direction and socket.
// arm64 has two 64-bit words in both timeval ABIs. Starnix likewise stores
// these options in SocketState rather than per FD. Zero means no deadline.
static int socket_timeout_index(uint64_t opt) {
    return opt == 20 || opt == 66 ? 0 : opt == 21 || opt == 67 ? 1 : -1;
}
static int new_socket(long type) {
    for (int i = fd_find(3, 0), end = (int)guest_nofile_limit(); i < end; i++)
        if (!handles[i].file) {
            if (zx_event_create(0, &handles[i].event))
                return -12;
            fd_set_file(i, &socket_node);
            handles[i].cloexec = type & 0x80000;
            handles[i].flags = type & 0x800;
            handles[i].kind = type & 15;
            handles[i].unix_netns = fl_netns_id();
            handles[i].sndbuf = handles[i].rcvbuf = socket_buffer_default;
            return i;
        }
    return -24;
}
#include "signalfd.inc"

#define PIDFD_SHARED_MAGIC 0x50464434u // "PFD4"
static int create_description_state(unsigned fd);
int guest_pidfd_install(struct guest_pidfd_ref ref, uint32_t process, unsigned flags) {
    if (ref.target <= 0 || ref.target >= FL_PID_LIMIT || !ref.generation || !process)
        return -3;
    int fd = fd_find(3, 0);
    if (fd >= (int)guest_nofile_limit())
        return -24;
    zx_handle_t wait;
    if (zx_handle_duplicate(process, ZX_RIGHT_WAIT | ZX_RIGHT_DUPLICATE |
                                     ZX_RIGHT_TRANSFER | ZX_RIGHT_INSPECT, &wait))
        return -12;
    handles[fd].event = wait;
    handles[fd].pidfd = ref;
    handles[fd].cloexec = 1;
    handles[fd].flags = 2 | (flags & 0x800u);
    fd_set_file(fd, &pidfd_node);
    if (create_description_state(fd)) {
        close_fd(fd);
        return -ENOMEM;
    }
    atomic_store(&handles[fd].event_state->remaining, PIDFD_SHARED_MAGIC);
    atomic_store(&handles[fd].event_state->flags, handles[fd].flags);
    return fd;
}
int guest_pidfd_get(int fd, struct guest_pidfd_ref *ref, unsigned *flags) {
    if ((unsigned)fd >= MAXFD || handles[fd].file != &pidfd_node)
        return -9;
    *ref = handles[fd].pidfd;
    *flags = handles[description(fd)].flags;
    return 0;
}
static int attach_event_state(unsigned fd, zx_handle_t vmo) {
    uintptr_t address;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, vmo, 0, 4096, &address))
        return -12;
    handles[fd].event_state = (struct event_state *)address;
    handles[fd].event_vmo = vmo;
    return 0;
}
static int create_description_state(unsigned fd) {
    if (handles[fd].event_state)
        return 0;
    zx_handle_t vmo;
    if (zx_vmo_create(4096, 0, &vmo))
        return -ENOMEM;
    if (attach_event_state(fd, vmo)) {
        zx_handle_close(vmo);
        return -ENOMEM;
    }
    atomic_init(&handles[fd].event_state->flags, handles[fd].flags);
    return 0;
}
// Linux fs/eventfd.c shares the count and file status across fork. Since
// guest gates are process-local, publish readiness again if a concurrent
// reader or writer changed the count while zx_object_signal was in flight.
static void publish_event_state(unsigned fd) {
    struct event_state *state = handles[description(fd)].event_state;
    uint64_t count;
    do {
        count = atomic_load(&state->count);
        zx_signals_t ready = (count ? ZX_USER_SIGNAL_0 : 0) |
                             (count < UINT64_MAX - 1 ? ZX_USER_SIGNAL_1 : 0);
        zx_object_signal(handles[fd].event, (ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1) & ~ready, ready);
    } while (count != atomic_load(&state->count));
}
static int socket_payload_in(int fd, long nr, const uint64_t *x, const char *route, size_t i,
                             void *dst, uintptr_t src, size_t len) {
    size_t done = 0;
    while (done < len) {
        size_t take = len - done, actual = 0;
        if (take > 262144)
            take = 262144;
        int invalid = !src || src > UINTPTR_MAX - len;
        int status = invalid ? ZX_ERR_INVALID_ARGS :
            zx_process_write_memory(zx_process_self(), (uintptr_t)dst + done, (void *)(src + done), take, &actual);
        if (status || !actual || actual > take) {
            static unsigned counts[2];
            unsigned n = ++counts[nr == FL_write];
            if (n <= 16 || !(n & (n - 1))) {
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                struct guest_vma_info info = {0};
                uintptr_t pos = src + done;
                int tracked = !invalid && guest_vma_lookup(pos, &info);
                char line[384];
                snprintf(line, sizeof line,
                         "FL_SOCKET_FAULT pid=%u tid=%u nr=%ld fd=%d resolved=%d route=%s kind=%u pair=%u pipe=%u side=%u iov=%zu len=%zu done=%zu take=%zu actual=%zu zx=%d invalid=%d page_off=%zu tracked=%d span=%zu file=%d shared=%d n=%u\n",
                         pid, fl_signal_reader(), nr, (int)x[0], fd, route, handles[fd].kind,
                         handles[fd].paired, handles[fd].pipe_end, handles[fd].spawn_side, i, len,
                         done, take, actual, status, invalid, (size_t)(pos & 4095), tracked,
                         tracked ? (size_t)(info.end - pos) : 0, info.file, info.shared, n);
                zx_debug_write(line, strlen(line));
            }
            return -EFAULT;
        }
        done += actual;
    }
    return 0;
}
#include "datagram.inc"
#include "inet-client.inc"

static int epoll_prepare_export(int owner);
static int epoll_prepare_snapshot(int owner);
static int epoll_map(unsigned fd, zx_handle_t vmo);
#include "spawn-pipe.inc"
#include "stream-waitall.inc"
#ifdef FL_CORE_IMAGES
#include "uevent-guest.inc"
#endif
#include <liblinux/dac.h>
// appspawn.cfg: init binds as root before exec. appspawn listens after exec.
// /system/etc/group assigns appspawn GID 6005, socket mode 0660.
static const char spawn_address[] = HUB_APPSPAWN;
static int spawn_socket(int fd) {
    return handles[fd].kind == 1 && handles[fd].length == sizeof spawn_address - 1 &&
           !memcmp(handles[fd].address, spawn_address, sizeof spawn_address - 1);
}
// Both teecd and libteec_vendor pass the exact abstract length, including
// the leading NUL. Trailing bytes form a different Linux socket address.
static int tee_address(const unsigned char *address, size_t length) {
    return length == sizeof HUB_TEE_SOCKET - 1 && !address[0] &&
           !memcmp(address + 1, &HUB_TEE_SOCKET[1], length - 1);
}
static int tee_listener_socket(int fd) {
    return !handles[fd].unix_netns && handles[fd].kind == 1 && tee_address(handles[fd].address, handles[fd].length);
}
static int tee_listener_access(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid && uid == HUB_TEE_UID && guest_real_uid() == HUB_TEE_UID &&
           !strcmp(guest_domain(), HUB_TEE_DOMAIN) && exe_path && !strcmp(exe_path, "/system/bin/teecd");
}
static int spawn_access(int server) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    const char *d = guest_domain();
    if (server)
        return !uid && (!*d || !strcmp(d, "u:r:init:s0") || !strcmp(d, "u:r:appspawn:s0"));
    return !uid || gid == 6005 || liblinux_pal_in_group_p(6005);
}
static zx_handle_t wait_object(unsigned fd) {
    if (handles[fd].listener)
        return handles[fd].listener;
    return handles[fd].datagram    ? handles[fd].datagram
           : handles[fd].connected ? handles[fd].connected
                                   : handles[fd].event;
}
static int socket_io(unsigned fd) { return handles[fd].datagram || handles[fd].connected; }
#include <liblinux/poll.h>
static int bbox_poll(int fd, struct fl_poll_source *source);
static int proc_mount_poll(int fd, struct fl_pollfd *p, struct fl_poll_source *s);
static int poll_lookup(struct fl_pollfd *p, struct fl_poll_source *source) {
    int fd = p->fd;
    if ((unsigned)fd < MAXFD && handles[fd].watch) {
        source->socket = handles[fd].watch;
        return 0;
    }
    const struct file *file = by_fd(fd);
    if (!file) {
        // The synthetic standard output streams use the debug console.
        p->revents = (fd == 1 || fd == 2) && !redirected[fd] ? p->events & (4 | 256) : 32;
        return 0;
    }
    if (file == &socket_node && !handles[fd].pipe_end && !handles[fd].paired)
        fd = description(fd);
    if (file == &inet_socket_node) {
        source->handle = handles[fd].event;
        source->read = ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_2;
        source->write = ZX_USER_SIGNAL_1;
        source->hangup = ZX_USER_SIGNAL_2;
        source->error = ZX_USER_SIGNAL_3;
        source->priority = ZX_USER_SIGNAL_4;
        source->read_hangup = ZX_USER_SIGNAL_5;
        return 0;
    }
    if (bbox_node(file))
        return bbox_poll(fd, source);
    if (kmsg_node(file))
        return kmsg_poll(fd, source);
    int proc = proc_mount_poll(fd, p, source);
    if (proc != -38)
        return proc;
    int ffs_poll = fl_ffs_poll(fd, p, source);
    if (ffs_poll != -38)
        return ffs_poll;
    int ptp = pty_poll(fd, p, source);
    if (ptp != -38)
        return ptp;
    source->handle = wait_object(fd);
    if (input_device(file)) {
        source->read = ZX_USER_SIGNAL_0;
        source->hangup = source->error = ZX_USER_SIGNAL_2;
        return 0;
    }
    if (file == &pidfd_node) {
        // Linux 6.6 pidfd_poll returns IN | RDNORM only.
        source->read = ZX_PROCESS_TERMINATED;
        return 0;
    }
    if (handles[fd].listener || handles[fd].listening) {
        // Listening sockets only report POLLIN/POLLRDNORM for queued
        // connections: no POLLOUT and no broker channel PEER_CLOSED HUP.
        if (handles[fd].listener) {
            source->read = ZX_CHANNEL_READABLE;
        } else {
            source->handle = handles[fd].event;
            source->read = ZX_USER_SIGNAL_0;
        }
        if (handles[fd].pending)
            p->revents = p->events & (1 | 64);
    } else if (socket_io(fd)) {
        if (handles[fd].pipe_end != 2)
            source->read = ZX_SOCKET_READABLE;
        p->revents |= socket_rd_poll_revents(p->events,
                                            handles[description(fd)].rd_shutdown);
        if (handles[fd].pipe_end != 1)
            source->write = ZX_SOCKET_WRITABLE;
        if (handles[fd].pipe_end == 2)
            source->error = ZX_SOCKET_PEER_CLOSED;
        else if (!handles[fd].datagram)
            source->hangup = ZX_SOCKET_PEER_CLOSED;
        if (handles[fd].connected && !handles[fd].pipe_end && handles[fd].kind == 1) {
            // Huawei Linux 6.6 net/unix/af_unix.c unix_poll(). EOF makes a
            // stream readable. A pipe reports HUP but never POLLRDHUP.
            source->read_hangup = ZX_SOCKET_PEER_CLOSED | ZX_SOCKET_PEER_WRITE_DISABLED;
            source->read |= source->read_hangup;
            source->write |= ZX_SOCKET_PEER_CLOSED;
        }
    } else if (file == &block_node || file == &fan_node) {
        source->read = ZX_USER_SIGNAL_0;
    } else if (file == &timer_node) {
        source->read = ZX_TIMER_SIGNALED;
    } else if (source->handle) {
        source->read = ZX_USER_SIGNAL_0;
        source->write = ZX_USER_SIGNAL_1;
    } else if ((file->mode >> 12) == 8 || (file->mode >> 12) == 4 || stream_device(file)) {
        p->revents = p->events & (1 | 4 | 64 | 256);
    } else {
        return -95;
    }
    return 0;
}
// A blocked write can need more room than POLLOUT promises. Give each
// sleeper a private wakeup event under the FD gate to avoid missed reads.
struct event_sleeper {
    struct event_sleeper *next;
    int fd, writing;
    zx_handle_t wake;
};
static struct event_sleeper *event_sleepers;
static void wake_event_sleepers(int fd, int writing) {
    for (struct event_sleeper *s = event_sleepers; s; s = s->next) {
        if (s->fd < 0 || (writing < 0 ? s->fd != fd :
            (description(s->fd) != description(fd) || s->writing != writing)))
            continue;
        if (writing < 0)
            s->fd = -1; // close, even if the slot is immediately reused
        zx_object_signal(s->wake, 0, ZX_USER_SIGNAL_0);
    }
}
static int wait_event_counter(int fd, int writing, uint64_t amount) {
    unsigned lead = description(fd);
    unsigned flags = (input_device(handles[fd].file) || handles[fd].file == &block_node || handles[fd].file == &fan_node) ? handles[lead].flags :
                     atomic_load(&handles[lead].event_state->flags);
    if (flags & 0x800)
        return -11;
    struct event_sleeper s = {.next = event_sleepers, .fd = fd, .writing = writing};
    if (zx_event_create(0, &s.wake))
        return -12;
    zx_handle_t interrupt;
    int error = fl_poll_begin(0, 0, 0, &interrupt);
    if (error) {
        zx_handle_close(s.wake);
        return error;
    }
    event_sleepers = &s;
    // Local wake covers close/dup replacement. A peer process can only
    // signal the common event. A large writer needs more than POLLOUT,
    // so recheck periodically if a remote reader frees additional room.
    zx_wait_item_t wait[] = {{s.wake, ZX_USER_SIGNAL_0, 0},
                             {interrupt, ZX_USER_SIGNAL_0, 0},
                             {handles[fd].event, writing ? ZX_USER_SIGNAL_1 : ZX_USER_SIGNAL_0, 0}};
    if (input_device(handles[fd].file))
        wait[2].waitfor |= ZX_USER_SIGNAL_2;
    int large = writing && amount > 1;
    guest_wait_unlock();
    int rc = zx_object_wait_many(wait, large ? 2 : 3,
                                 large ? zx_deadline_after(1000000) : ZX_TIME_INFINITE);
    if (rc == ZX_ERR_TIMED_OUT)
        rc = 0;
    guest_wait_lock();
    struct event_sleeper **slot = &event_sleepers;
    while (*slot != &s)
        slot = &(*slot)->next;
    *slot = s.next;
    zx_handle_close(s.wake);
    // Prefer an actual event over a signal arriving at the same time.
    // A peer may have consumed a shared signal before gate reacquisition.
    int ready = (wait[0].pending & wait[0].waitfor) ||
                (!large && (wait[2].pending & wait[2].waitfor));
    return fl_poll_end(s.fd < 0 ? -EBADF : rc ? -EIO :
                       !ready && fl_poll_interrupted() ? -EINTR : 0);
}
#ifdef FL_CORE_IMAGES
#include "evdev.inc"
#endif
#include "block-monitor.inc"
#include "pselect.inc"
#include "epoll.inc"
#include "socketpair.inc"
#include "inotify.inc"
// One socket write per pipe transfer. Do not consume a partial slot for a
// PIPE_BUF-sized write. Inherited write ends lack ZX_RIGHT_SET_PROPERTY,
// so a short wait must also work without setting a socket threshold.
static int pipe_write_room(int fd, size_t bytes) {
    zx_handle_t h = handles[fd].connected;
    for (;;) {
        zx_info_socket_t info;
        if (zx_object_get_info(h, ZX_INFO_SOCKET, &info, sizeof info, NULL, NULL))
            return -5;
        if (info.tx_buf_max >= info.tx_buf_size + bytes)
            return 0;
        if (!zx_object_wait_one(h, ZX_SOCKET_PEER_CLOSED, 0, NULL))
            return -32;
        if (file_status(fd) & 0x800)
            return -11;
        guest_wait_unlock();
        int rc = zx_object_wait_one(h, ZX_SOCKET_PEER_CLOSED, zx_deadline_after(1000000), NULL);
        guest_wait_lock();
        if (handles[fd].connected != h)
            return -9;
        if (rc != ZX_ERR_TIMED_OUT)
            return rc ? -5 : -32;
    }
}
// Use the server endpoint on both sides, as in spawn_read_result.
// Preserve the existing event prefix used by desktop boot checks.
static unsigned long long spawn_connection_id(int fd) {
    zx_info_handle_basic_t info = {0};
    if (fd < 0 || zx_object_get_info(handles[fd].connected, ZX_INFO_HANDLE_BASIC,
                                     &info, sizeof info, NULL, NULL))
        return 0;
    return handles[fd].spawn_side == 1 ? info.related_koid : info.koid;
}
static void spawn_endpoint_event(const char *event, int fd) {
    char line[128];
    snprintf(line, sizeof line, "FL_APPSPAWN %s ms=%lld conn=%llu\n", event,
             (long long)(zx_clock_get_monotonic() / 1000000),
             spawn_connection_id(fd));
    zx_debug_write(line, strlen(line));
}
// A timeout while AppSpawn is prelinking may be a control request.
// Sample complete non-launch headers separately. Never log guest payloads.
static void spawn_control_event(int fd, const char *bytes, size_t actual) {
    uint32_t header[3];
    if (actual < 276)
        return;
    memcpy(header, bytes, sizeof header);
    if (header[0] != 0xef201234 || !header[1] || header[2] != actual)
        return;
    static unsigned count[2];
    unsigned client = handles[fd].spawn_side == 1;
    unsigned n = ++count[client];
    if (n > 64 && (n & (n - 1)))
        return;
    char line[160];
    snprintf(line, sizeof line, "FL_APPSPAWN_CONTROL side=%u type=%u ms=%lld conn=%llu samples=%u\n",
             client ? 1u : 2u, header[1], (long long)(zx_clock_get_monotonic() / 1000000),
             spawn_connection_id(fd), n);
    zx_debug_write(line, strlen(line));
}
struct spawn_read_trace {
    unsigned side, open_flags, flags;
    zx_time_t start, wait, lock, frame;
    struct socket_wait_times times;
    int64_t timeout;
    int waited, wrc;
};
static long spawn_read_result(const struct spawn_read_trace *t, int fd, long nr,
                              const char *stage, int status, long result) {
    if (!((t->side == 1 && result == -EAGAIN) || (t->side == 2 && !result)))
        return result;
    static unsigned samples[2];
    unsigned n = ++samples[t->side - 1];
    if (n > 8 && (n & (n - 1)) && !(t->side == 1 && t->wrc == ZX_ERR_TIMED_OUT))
        return result;
    zx_time_t now = zx_clock_get_monotonic();
    zx_info_handle_basic_t info = {0};
    zx_object_get_info(handles[fd].connected, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL);
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[576];
    int len = snprintf(line, sizeof line,
        "FL_APPSPAWN_READ side=%u pid=%u tid=%u fd=%d nr=%ld conn=%llu koid=%llu rc=%ld stage=%s status=%d "
        "ms=%lld start_ms=%lld kernel_ns=%lld reentry_ns=%lld timeout_ns=%lld "
        "nonblock=%u dontwait=%u flags=%x waited=%d wrc=%d wait_ns=%lld lock_ns=%lld frame_ns=%lld elapsed_ns=%lld n=%u\n",
        t->side, pid, fl_signal_reader(), fd, nr, (unsigned long long)(t->side == 1 ? info.related_koid : info.koid),
        (unsigned long long)info.koid, result, stage, status, (long long)(now / 1000000),
        (long long)(t->start / 1000000), (long long)t->times.kernel, (long long)t->times.reentry,
        (long long)t->timeout, !!(t->open_flags & 0x800),
        !!(t->flags & 64), t->flags, t->waited, t->wrc, (long long)t->wait, (long long)t->lock,
        (long long)t->frame, (long long)(now - t->start), n);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
    return result;
}
static void drop_stream_buffer(char **p) { free(*p); }

// SOCK_SEQPACKET and paired SOCK_DGRAM discard any unread tail of a packet whose prefix did not fit
// in the caller's buffer, so the next read starts at the next packet boundary.
static size_t unix_seq_drain(int fd) {
    uint64_t left = stream_remaining(fd);
    size_t dropped = 0;
    char sink[2048];
    while (left && dropped < (1u << 20)) {
        size_t chunk = left < sizeof sink ? (size_t)left : sizeof sink, got = 0;
        int rc = zx_socket_read(handles[fd].connected, 0, sink, chunk, &got);
        if (rc || !got)
            break;
        dropped += got;
        left -= got;
    }
    stream_set_remaining(fd, 0);
    return dropped;
}

// Bounded option cache keyed by the per-socket event's unique kernel koid, so
// closed/reused fd numbers never inherit a previous socket's option values.
static struct {
    uint64_t koid;
    struct ipc28_unix_opts opts;
} unix_opt_cache[128];
static unsigned unix_opt_cursor;
static struct ipc28_unix_opts *unix_extra_opts(int fd, int create) {
    zx_info_handle_basic_t info;
    uint64_t koid = 0;
    if (handles[description(fd)].event &&
        !zx_object_get_info(handles[description(fd)].event, ZX_INFO_HANDLE_BASIC,
                            &info, sizeof info, NULL, NULL))
        koid = info.koid;
    if (!koid)
        return NULL;
    for (unsigned i = 0; i < sizeof unix_opt_cache / sizeof *unix_opt_cache; ++i)
        if (unix_opt_cache[i].koid == koid)
            return &unix_opt_cache[i].opts;
    if (!create)
        return NULL;
    unsigned slot = unix_opt_cursor++ % (sizeof unix_opt_cache / sizeof *unix_opt_cache);
    unix_opt_cache[slot].koid = koid;
    unix_opt_cache[slot].opts = (struct ipc28_unix_opts){0};
    return &unix_opt_cache[slot].opts;
}

static long unix_socket_setsockopt(int fd, uint64_t *x) {
    if (x[1] != 1)
        return -EOPNOTSUPP;
    if (x[2] == 32 || x[2] == 33) {
        if (!guest_net_capable(12))
            return -EPERM;
        unsigned val;
        if ((int)x[4] < 4)
            return -EINVAL;
        if (__arch_copy_from_user(&val, (void *)x[3], 4))
            return -EFAULT;
        if ((int)val < 0)
            val = 0;
        if (x[2] == 32)
            handles[fd].sndbuf = socket_buffer_size(val, 1);
        else
            handles[fd].rcvbuf = socket_buffer_size(val, 0);
        return 0;
    }
    if (x[2] == 16 || x[2] == 7 || x[2] == 8) {
        unsigned val;
        if ((int)x[4] < 4)
            return -EINVAL;
        if (__arch_copy_from_user(&val, (void *)x[3], 4))
            return -EFAULT;
        if (x[2] == 16)
            handles[fd].passcred = !!val;
        if (x[2] == 7)
            handles[fd].sndbuf = socket_buffer_size(val, 1);
        if (x[2] == 8)
            handles[fd].rcvbuf = socket_buffer_size(val, 0);
        return 0;
    }
    if (x[2] == 13) {
        if ((int)x[4] < 8)
            return -EINVAL;
        int lv[2];
        if (__arch_copy_from_user(lv, (void *)x[3], sizeof lv))
            return -EFAULT;
        struct ipc28_unix_opts *opts = unix_extra_opts(fd, 1);
        if (!opts)
            return -ENOMEM;
        return ipc28_unix_linger_set(opts, x[4], lv[0], lv[1]);
    }
    int direction = socket_timeout_index(x[2]);
    if (direction >= 0) {
        int64_t tv[2];
        if ((int)x[4] < (int)sizeof tv)
            return -EINVAL;
        if (__arch_copy_from_user(tv, (void *)x[3], sizeof tv))
            return -EFAULT;
        if (tv[1] < 0 || tv[1] >= 1000000)
            return -EDOM;
        int64_t ns = tv[1] * 1000;
        // Linux sock_set_timeout writes 0 (infinite) for negative tv_sec.
        handles[description(fd)].timeout[direction] = tv[0] < 0 ? 0 :
            tv[0] > (INT64_MAX - ns) / 1000000000 ? 0 : tv[0] * 1000000000 + ns;
        return 0;
    }
    int val;
    if ((int)x[4] < 4)
        return -EINVAL;
    if (__arch_copy_from_user(&val, (void *)x[3], 4))
        return -EFAULT;
    unsigned opt_uid = 0, opt_gid = 0;
    uint64_t caps = guest_access_ids(1, &opt_uid, &opt_gid);
    struct ipc28_unix_opts *opts = unix_extra_opts(fd, 1);
    if (!opts)
        return -ENOMEM;
    int rc = ipc28_unix_opt_set(opts, x[1], x[2], val, caps);
    if (rc == 1)
        return -ENOPROTOOPT;
    return rc < 0 ? rc : 0;
}

// Canonical AF_UNIX stream/seqpacket hub key and cached address bytes.
// Pathname keys are normalized absolute paths (matching pathname_suffix /
// realpath / unlink); abstract keys are '@abs/...' strings starting with '@'
// that never collide with '/' pathname keys. Cached address keeps canonical
// path string for pathname sockets and raw sun_path bytes for abstract ones.
static int stream_addr_canonical(unsigned netns, const unsigned char *sun_path, size_t raw_len,
                                 char key[110], char store[110], size_t *store_len) {
    if (raw_len < 1 || raw_len > 108)
        return -22;
    char path_out[512];
    int rc = unix_datagram_addr_key(netns, sun_path, raw_len, key, path_out);
    if (rc)
        return rc;
    if (sun_path[0]) {
        size_t n = strlen(path_out);
        if (!n || n >= 110)
            return -36;
        memcpy(store, path_out, n + 1);
        *store_len = n;
    } else {
        memcpy(store, sun_path, raw_len);
        *store_len = raw_len;
    }
    return 0;
}

static long event_call(long nr, uint64_t *x, char path[512]);
#include "vtest-drain.inc"

static long event_dispatch(long nr, uint64_t *x, char path[512]) {
    int fd = x[0];
    const struct file *file = by_fd(fd);
    if (nr == FL_socket && (x[0] == INET_AF_INET || x[0] == INET_AF_INET6 || x[0] == INET_AF_PACKET))
        return inet_open_guest(x);
    if (file == &inet_socket_node && nr != FL_fcntl) {
        long net = inet_guest_call(fd, nr, x);
        if (net != -38) return net;
    }
    // Only descriptor flags are per alias. Route address, connection,
    // listening, peer identity and socket options to the open description.
    // Pipe and socketpair handles stay local for SCM_RIGHTS and fork.
    if (file == &socket_node && nr != FL_fcntl &&
        ((!handles[fd].paired && !handles[fd].pipe_end) ||
         nr == FL_getsockopt || nr == FL_setsockopt))
        fd = description(fd);
#ifdef FL_CORE_IMAGES
    if (input_device(file)) {
        long ret = evdev_io(nr, fd, x);
        if (ret != -ENOSYS)
            return ret;
    }
#endif
    if (nr == FL_open_by_handle_at)
        return fan_open_handle(x);
    if (nr == FL_name_to_handle_at)
        return -EOPNOTSUPP;
    if (nr == FL_fanotify_init || nr == FL_fanotify_mark) {
        long rc = nr == FL_fanotify_init ? fan_open(x[0], x[1]) : fan_mark_call(x);
        static unsigned samples;
        if (samples++ < 12) {
            char msg[128];
            snprintf(msg, sizeof msg, "FL_FANOTIFY nr=%ld flags=%x mask=%lx rc=%ld\n",
                     nr, (unsigned)x[nr == FL_fanotify_mark], nr == FL_fanotify_mark ? x[2] : 0, rc);
            zx_debug_write(msg, strlen(msg));
        }
        return rc;
    }
    if (file == &fan_node) {
        switch (nr) {
        case FL_read: return fan_read(fd, x[1], x[2]);
        case FL_write: return fan_answer(fd, x[1], x[2]);
        case FL_ioctl:
            if ((unsigned)x[1] == 0x541b) {
                int bytes = hub_fan(HF_AVAILABLE, handles[fd].kind, 0, 0, NULL, NULL, NULL, NULL);
                if (bytes < 0)
                    return bytes;
                return copyout(x[2], &bytes, sizeof bytes) < 0 ? -EFAULT : 0;
            }
            break;
        case FL_writev: return -EINVAL;
        case FL_pread64: case FL_pwrite64: case FL_preadv: case FL_pwritev: case FL_lseek:
            return -ESPIPE;
        }
    }
    if (file == &pidfd_node) {
        switch (nr) {
        case FL_read: case FL_write: case FL_readv: case FL_writev:
            return -22;
        case FL_pread64: case FL_pwrite64: case FL_preadv: case FL_pwritev: case FL_lseek:
            return -29;
        }
    }
    if (file == &block_node) {
        switch (nr) {
        case FL_read: case FL_readv:
            return block_monitor_read(fd, nr, x);
        case FL_write: case FL_writev:
            return -9;
        case FL_pread64: case FL_pwrite64: case FL_preadv: case FL_pwritev: case FL_lseek:
            return -29;
        }
    }
    if (nr == FL_signalfd4)
        return signal_fd_open(x);
    if (file == &signal_node && nr == FL_read)
        return signal_fd_read(fd, x[1], x[2]);
    if (nr == FL_inotify_init1 || nr == FL_inotify_add_watch || nr == FL_inotify_rm_watch ||
        (file == &notify_node && (nr == FL_read || (nr == FL_ioctl && (unsigned)x[1] == 0x541b))))
        return notify_call(nr, x);
#ifdef FL_CORE_IMAGES
    if (file == &socket_node && handles[fd].netlink) {
        switch (nr) {
        case FL_bind: return ue_bind(fd, x);
        case FL_getsockname: return ue_name(fd, x);
        case FL_getsockopt: case FL_setsockopt: {
            long rc = ue_sockopt(fd, nr == FL_setsockopt, x);
            if (rc != -ENOSYS) {
                if (nr == FL_setsockopt && rc)
                    setsockopt_fail_log(fd, x, rc);
                return rc;
            }
            break;
        }
        case FL_read: case FL_readv: case FL_recvmsg: case FL_recvfrom: case FL_recvmmsg:
            return ue_receive(fd, nr, x);
        case FL_connect: case FL_sendmsg: case FL_sendto: case FL_write: case FL_writev:
            return -EOPNOTSUPP;
        }
    }
#endif
    if (file == &socket_node && handles[fd].kind == 2 && !handles[fd].paired &&
        (nr == FL_readv || nr == FL_writev || nr == FL_sendto || nr == FL_sendmsg || nr == FL_recvmsg ||
         nr == FL_recvmmsg || nr == FL_sendmmsg || nr == FL_write || nr == FL_recvfrom || nr == FL_read))
        return datagram_io(fd, nr, x);
    if (file == &socket_node && !handles[fd].pipe_end && !handles[fd].netlink &&
        (nr == FL_recvmmsg || nr == FL_sendmmsg) &&
        (handles[fd].kind == 1 || handles[fd].kind == 5 || handles[fd].paired))
        return unix_batch_io(fd, nr, x, event_call, path);
    if (nr == FL_pipe2 || nr == FL_socketpair) {
        // Only socketpair encodes a socket type in the low bits.
        unsigned type = (unsigned)x[1];
        unsigned flags = nr == FL_socketpair ? type & ~15u : type;
        if (flags & ~0x80800u)
            return -EINVAL;
        if (nr == FL_socketpair) {
            if (x[0] != 1)
                return -97;
            // Linux unix_create supports SOCK_STREAM, SOCK_DGRAM and
            // SOCK_SEQPACKET, and rejects unsupported types with ESOCKTNOSUPPORT.
            unsigned pair_type = x[1] & 15;
            if (pair_type != 1 && pair_type != 2 && pair_type != 5)
                return -94;
            if (x[2] && x[2] != 1)
                return -93;
        }
        unsigned endpoint = nr == FL_socketpair ? type : flags | 1u;
        int pair[2];
        pair[0] = new_socket(endpoint);
        if (pair[0] < 0)
            return pair[0];
        pair[1] = new_socket(endpoint);
        if (pair[1] < 0) {
            close_fd(pair[0]);
            return pair[1];
        }
        int rc =
            zx_socket_create(0, &handles[pair[0]].connected, &handles[pair[1]].connected) ? -12 : 0;
        if (!rc && nr == FL_socketpair &&
            zx_socket_create(ZX_SOCKET_DATAGRAM, &handles[pair[0]].spawn_control,
                             &handles[pair[1]].spawn_control))
            rc = -ENOMEM;
        for (int i = 0; i < 2; i++) {
            if (!rc && create_description_state(pair[i]))
                rc = -ENOMEM;
            if (!rc)
                atomic_init(&handles[pair[i]].event_state->flags, handles[pair[i]].flags);
            if (nr == FL_pipe2) {
                handles[pair[i]].pipe_end = i + 1;
                strcpy(handles[pair[i]].buffer_owner, guest_domain());
                handles[pair[i]].flags |= i;
                if (handles[pair[i]].event_state)
                    atomic_store(&handles[pair[i]].event_state->flags, handles[pair[i]].flags);
            } else {
                handles[pair[i]].paired = 1;
                handles[pair[i]].kind = x[1] & 15;
                handles[pair[i]].flags |= 2;
                if (handles[pair[i]].event_state)
                    atomic_store(&handles[pair[i]].event_state->flags, handles[pair[i]].flags);
                strcpy(handles[pair[i]].buffer_owner, guest_domain());
                struct peer_info *peer = &handles[pair[i]].peer;
                guest_ids(&peer->ids[0], &peer->ids[1], &peer->ids[2]);
                strcpy(peer->domain, guest_domain());
            }
        }
        if (!rc && copyout(x[nr == FL_pipe2 ? 0 : 3], pair, sizeof pair) < 0)
            rc = -14;
        if (rc) {
            close_fd(pair[0]);
            close_fd(pair[1]);
        }
        return rc;
    }
    if (nr == FL_timerfd_create || nr == FL_timerfd_settime || nr == FL_timerfd_gettime ||
        (file == &timer_node && (nr == FL_read || nr == FL_write || nr == FL_ioctl)))
        return guest_timerfd(nr, x);
    if (nr == FL_eventfd2) {
        if ((unsigned)x[1] & ~0x80801u)
            return -22;
        int i = new_socket(x[1]);
        if (i < 0)
            return i;
        fd_set_file(i, &event_node);
        strcpy(handles[i].buffer_owner, guest_domain());
        handles[i].flags |= 2; // O_RDWR
        zx_handle_t vmo = 0;
        if (zx_vmo_create(4096, 0, &vmo) || attach_event_state(i, vmo)) {
            if (vmo)
                zx_handle_close(vmo);
            close_fd(i);
            return -12;
        }
        atomic_init(&handles[i].event_state->count, (unsigned)x[0]);
        atomic_init(&handles[i].event_state->flags, handles[i].flags);
        publish_event_state(i);
        return i;
    }
    if (file == &event_node && (nr == FL_write || nr == FL_read || nr == FL_readv)) {
        // Presentation sync files support poll and sync ioctls. A guest
        // eventfd write or read must not change their completion state.
        if (handles[description(fd)].event_state->present_point)
            return -EINVAL;
        // 6.6 fs/eventfd.c uses .read_iter but a scalar .write method.
        struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
        if (nr == FL_readv) {
            int rc = import_io_vectors(&list, x[1], x[2]);
            if (rc || !list.bytes)
                return rc;
        }
        if ((nr == FL_readv ? list.bytes : x[2]) < 8)
            return -22;
        uint64_t value = 0;
        int writing = nr == FL_write;
        if (writing) {
            if (__arch_copy_from_user(&value, (void *)x[1], 8))
                return -14;
            if (value == UINT64_MAX)
                return -22;
        }
        for (;;) {
            struct event_state *state = handles[description(fd)].event_state;
            uint64_t old = atomic_load(&state->count);
            if (writing ? old >= UINT64_MAX - value : !old) {
                int rc = wait_event_counter(fd, writing, value);
                if (rc)
                    return rc;
                continue;
            }
            if (!writing)
                value = handles[fd].kind & 1 ? 1 : old;
            uint64_t next = writing ? old + value : old - value;
            if (atomic_compare_exchange_weak(&state->count, &old, next))
                break;
        }
        publish_event_state(fd);
        if (value)
            wake_event_sleepers(fd, !writing);
        // eventfd_read removes the count before copy_to_iter.
        if (!writing && (nr == FL_readv ? scatter_io(list.v, x[2], &value, 8) :
                                         copyout(x[1], &value, 8)) != 8)
            return -14;
        return 8;
    }
    switch (nr) {
    case FL_fchown:
    case FL_fchmod:
#ifdef FL_CORE_IMAGES
        if (file && file->path && bundle_group(file->path)) {
            int rc = bundle_config_metadata();
            if (rc)
                return rc;
        }
        if (usb_file_id(file) >= 0)
            return usb_meta_change(file, nr == FL_fchmod, x[1], x[2]);
        if (file && file->path && !strcmp(file->path, "/proc/cmdline"))
            return nr == FL_fchown && initial_task() ? guest_cmdline_chown(x[1], x[2]) : -EPERM;
#endif
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
        if (boot_static_attr(file))
            return boot_static_change(file, nr == FL_fchmod, x[1], x[2]);
#endif
#ifdef FL_CORE_IMAGES
        if (file && hguard_index(file))
            return hguard_set(file, nr == FL_fchmod, x[1], x[2]);
        if (file && fom_index(file))
            return nr == FL_fchown ? fom_chown(file, x[1], x[2]) : -EPERM;
#endif
        if (file && file->path) {
            long pe_fd_meta = fl_proc_ext_chmod_chown_fd(file->path, nr, (unsigned)x[1], (unsigned)x[2]);
            if (pe_fd_meta != -38)
                return pe_fd_meta;
            long vx_fd_meta = vx_chmod_chown_fd(file, nr, (unsigned)x[1], (unsigned)x[2]);
            if (vx_fd_meta != -38)
                return vx_fd_meta;
        }
        if (!file)
            return -9;
        if (file != &socket_node && (file->mode >> 12) == 2 && file->path &&
            !strncmp(file->path, "/dev/", 5)) {
            unsigned base_uid = 0, base_gid = 0;
            int pi = param_index(file);
            if (pi >= 0) {
                base_uid = params[pi].uid;
                base_gid = params[pi].gid;
            }
            return dev_extra_change(file->path, file->mode, base_uid, base_gid,
                                    nr == FL_fchmod, x[1], x[2]);
        }
        if (file == &socket_node) {
            unsigned lead = description(fd);
            if (handles[lead].length) {
                char spath[512];
                size_t n = handles[lead].length < sizeof spath - 1 ? handles[lead].length : sizeof spath - 1;
                memcpy(spath, handles[lead].address, n);
                spath[n] = 0;
                long sr = nr == FL_fchmod ? sock_chmod_path(spath, (unsigned)x[1]) :
                          sock_chown_path(spath, (unsigned)x[1], (unsigned)x[2]);
                if (sr != -38)
                    return sr;
            }
            if (nr == FL_fchmod)
                handles[fd].mode = x[1] & 07777;
            else {
                if ((unsigned)x[1] != UINT32_MAX)
                    handles[fd].uid = x[1];
                if ((unsigned)x[2] != UINT32_MAX)
                    handles[fd].gid = x[2];
            }
            return 0;
        }
        if (file->path && security_path(file->path) && nr == FL_fchmod)
            return security_chmod_path(file->path, (unsigned)x[1]);
        if (!mutable_node(file) && !backing(file))
            return -30;
        {
            int updated = workspace_owner_mode(file, nr == FL_fchmod, x[1], x[2]);
            if (updated)
                return updated;
            int inode = param_index(file);
            if (inode >= 0 && params[inode].registered && file->path && file->path[0]) {
                int rc = publish_wsfile(&params[inode].file, 0);
                if (rc)
                    return rc;
            }
            struct vfs_acl_slot *acl = vfs_acl_local(file, 0);
            if (acl)
                fl_acl_chmod(acl->bytes, acl->length, file->mode);
            publish_bundle_change(file, 0, 1);
            publish_dir(file);
            notify_change(file, I_ATTRIB, 0);
            return 0;
        }
    case FL_fchmodat:
    case FL_fchmodat2:
    case FL_fchownat:
    case FL_unlinkat: {
        int is_chmod = (nr == FL_fchmodat || nr == FL_fchmodat2);
        unsigned fflags = nr == FL_fchmodat2 ? (unsigned)x[3] : nr == FL_fchownat ? (unsigned)x[4] : 0;
        if (nr == FL_fchmodat2 && (fflags & ~(0x100UL | 0x1000UL)))
            return -22;
        int follow_last = nr == FL_unlinkat ? 0 : !(fflags & 0x100);
        if (is_chmod)
            nr = FL_fchmodat;
        if (nr == FL_unlinkat && (x[2] & ~0x200UL))
            return -22;
        int trailing_slash = 0;
        int rc = pathname_suffix(path, x[1], &trailing_slash);
        if (!rc)
            rc = resolve_at(fd, path);
        // Keep the final component distinct until unlinkat has checked it.
        // Folding "." or ".." here would remove the containing directory.
        if (!rc && nr == FL_unlinkat) {
            const char *last = strrchr(path, '/');
            last = last ? last + 1 : path;
            if (!strcmp(last, "."))
                return x[2] ? -22 : -21;
            if (!strcmp(last, ".."))
                return x[2] ? -39 : -21;
            if (!strcmp(path, "/"))
                return x[2] ? -16 : -21;
        }
        // Unlink the final link itself. Parent links still select the directory.
        if (!rc)
            rc = expand_links(path, follow_last);
        if (rc)
            return rc;
        if (nr == FL_unlinkat && hm_no_delete(path))
            return -EPERM;
        {
            int dp_meta = debug_pseudo_chmod_chown(path, nr, x);
            if (dp_meta != -38)
                return dp_meta;
#ifdef FL_CORE_IMAGES
            long sec_meta = sec_ext4_meta(path, nr, x);
            if (sec_meta != -38)
                return sec_meta;
#endif
        }
        if (nr == FL_unlinkat) {
            long ffs_unlink = fl_ffs_link(path, NULL);
            if (ffs_unlink != -38)
                return ffs_unlink;
            unsigned bpf_cpid = 0, bpf_cuid = 0, bpf_cgid = 0;
            guest_ids(&bpf_cpid, &bpf_cuid, &bpf_cgid);
            long bru = bpf_unlink_path_ex(path, (unsigned)x[2], bpf_cpid, (long)(int64_t)x[0]);
            if (bru != -38)
                return bru;
        }
        if (cg_visible(path)) {
            if (nr == FL_unlinkat && !x[2])
                return -EPERM;
            if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
                return -EINVAL;
            struct cg_req req = {.action = nr == FL_unlinkat ? CG_REMOVE :
                nr == FL_fchownat ? CG_OWNER : CG_MODE, .mode = x[2], .uid = x[2], .gid = x[3],
                .mount_target = cg_vfs_mount_target(path)};
            return guest_cgroup(path, &req);
        }
        if (!strncmp(path, "/proc/self/fd/", 14)) {
            unsigned index = 0;
            for (const char *c = path + 14; *c; c++) {
                if (*c < '0' || *c > '9')
                    return -2;
                index = index * 10 + (*c - '0');
                if (index >= MAXFD)
                    return -9;
            }
            if (nr == FL_fchmodat && by_fd(index) &&
                (mutable_node(by_fd(index)) || backing(by_fd(index)) || by_fd(index) == &socket_node)) {
                uint64_t change[6] = {index, x[2]};
                return event_call(FL_fchmod, change, path);
            }
            if (nr == FL_fchownat && by_fd(index) == &socket_node) {
                uint64_t change[6] = {index, x[2], x[3]};
                return event_call(FL_fchown, change, path);
            }
            if (handles[index].ref && nr == FL_fchmodat) {
                handles[handles[index].ref].mode = x[2] & 07777;
                return 0;
            }
        }
#ifdef FL_CORE_IMAGES
        if (bundle_config_scope(path) && !workspace(path, 0))
            return -ENOENT;
        if (bundle_group(path)) {
            if (nr == FL_unlinkat) {
                rc = bundle_config_check(path, 1);
                if (rc)
                    return rc;
            } else {
                if (nr == FL_fchownat && (fflags & ~(0x100u | 0x1000u)))
                    return -EINVAL;
                rc = bundle_config_metadata();
                if (rc)
                    return rc;
            }
        }
        int usb_node = fl_usb_index(path);
        if (usb_node >= 0 && nr != FL_unlinkat) {
            if (nr == FL_fchownat && (fflags & ~(0x100u | 0x1000u)))
                return -EINVAL;
            const struct file *usb = NULL;
            rc = usb_lookup(usb_node, &usb);
            if (rc)
                return rc;
            if (trailing_slash && (usb->mode >> 12) != 4)
                return -ENOTDIR;
            return usb_meta_change(usb, is_chmod, x[2], x[3]);
        }
        if (!strcmp(path, "/proc/cmdline")) {
            if (trailing_slash)
                return -ENOTDIR;
            if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
                return -EINVAL;
            return nr == FL_fchownat && initial_task() ? guest_cmdline_chown(x[2], x[3]) : -EPERM;
        }
#endif
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
        if (nr != FL_unlinkat && (!strncmp(path, "/dev/", 5) || !strncmp(path, "/sys/class/", 11) ||
                                  !strncmp(path, "/sys/devices/", 13))) {
            const struct file *dev = lookup_link(path);
            if (device_attr(dev)) {
                if (trailing_slash)
                    return -ENOTDIR;
                if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
                    return -EINVAL;
                return device_change(dev, nr == FL_fchmodat, x[2], x[3]);
            }
            if (dev && boot_static_attr(dev)) {
                if (trailing_slash && (dev->mode >> 12) != 4)
                    return -ENOTDIR;
                if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
                    return -EINVAL;
                return boot_static_change(dev, nr == FL_fchmodat, x[2], x[3]);
            }
            const struct file *extra_dev = dev ? dev : lookup(path);
            if (extra_dev && (extra_dev->mode >> 12) == 2 && !strncmp(path, "/dev/", 5)) {
                if (trailing_slash)
                    return -ENOTDIR;
                if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
                    return -EINVAL;
                unsigned bu = 0, bg = 0;
                int pi = param_index(extra_dev);
                if (pi >= 0) {
                    bu = params[pi].uid;
                    bg = params[pi].gid;
                }
                return dev_extra_change(path, extra_dev->mode, bu, bg, nr == FL_fchmodat, x[2], x[3]);
            }
        }
#endif
#ifdef FL_CORE_IMAGES
        const struct file *hg = hguard_lookup(path);
        if (hg) {
            if (trailing_slash)
                return -ENOTDIR;
            if (nr == FL_unlinkat)
                return -EPERM;
            if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
                return -EINVAL;
            return hguard_set(hg, nr == FL_fchmodat, x[2], x[3]);
        }
        const struct file *fom = fom_lookup(path);
        if (fom) {
            if (trailing_slash && fom != &fom_nodes[FOM_DIRECTORY])
                return -ENOTDIR;
            if (nr != FL_fchownat)
                return -EPERM;
            if (x[4] & ~(0x100UL | 0x1000UL))
                return -EINVAL;
            return fom_chown(fom, x[2], x[3]);
        }
#endif
        {
            long pe_meta = fl_proc_ext_chmod_chown_path(path, nr, x, trailing_slash);
            if (pe_meta != -38)
                return pe_meta;
        }
        {
            long vx_meta = vx_chmod_chown(path, nr, x, trailing_slash);
            if (vx_meta != -38)
                return vx_meta;
        }
#ifdef FL_NVE
        if (!strcmp(path, "/dev/nve0"))
            return nr == FL_fchownat ? nve_assign(x[2], x[3]) : -1;
#endif
        struct file *node = workspace(path, 0);
        int imported = 0;
        if (!node && nr == FL_unlinkat && x[2] && exe_path && installer_label_subject() &&
            !strncmp(path, "/data/app/el1/bundle/public/", sizeof "/data/app/el1/bundle/public/" - 1) &&
            hub_install_directory(path) && !lookup_link(path)) {
            // Import metadata only. The normal rmdir path below still checks
            // mount points, local descendants and PID 1's complete registry.
            rc = installer_parent_access(path, 3, 0x200);
            if (rc)
                return rc;
            node = import_dir(path);
            imported = !!node;
        }
        if (node) {
            if (!mutable_node(node) && !backing(node))
                return -30;
            if (nr == FL_fchmodat || nr == FL_fchownat) {
                int updated = workspace_owner_mode(node, nr == FL_fchmodat, x[2], x[3]);
                if (updated)
                    return updated;
            }
            if (nr == FL_unlinkat) {
                if (mount_busy(path))
                    return -16;
                int dir = (node->mode >> 12) == 4;
                if (trailing_slash && !dir)
                    return -20;
                if (dir != !!x[2])
                    return dir ? -21 : -20;
                if (dir) {
                    size_t len = strlen(path);
                    unsigned children = 0, nested = 0;
                    for (unsigned j = 0; j < workspace_limit; j++) {
                        const char *name = params[j].path;
                        if (strncmp(path, name, len) || name[len] != '/')
                            continue;
                        if (strchr(name + len + 1, '/'))
                            nested++;
                        else
                            children++;
                    }
                    if (children || nested) {
                        if (!strcmp(guest_domain(), "u:r:installs:s0")) {
                            static unsigned counts[2];
                            unsigned n = ++counts[!!children];
                            int slot = param_index(node);
                            if (slot >= 0 && !(n & (n - 1))) {
                                char msg[160];
                                snprintf(msg, sizeof msg,
                                         "FL_RMDIR children=%u nested=%u samples=%u opens=%u reads=%u entries=%u\n",
                                         children, nested, n, params[slot].dir_opens,
                                         params[slot].dir_reads, params[slot].dir_entries);
                                zx_debug_write(msg, strlen(msg));
                            }
                        }
                        return -39;
                    }
                }
                if (dir) {
                    int rc = imported ? hub_directory_update(path, NULL) :
                                        change_shared_directory(path, NULL, 0, NULL);
                    if (rc)
                        return rc;
                }
                int removed = workspace_change(node, NULL);
                if (removed)
                    return removed;
                publish_bundle(node, 1);
                notify_change(node, I_DELETE, 0);
                notify_change(node, I_DELETE_SELF, 0);
                hmfs_deleted(node, 0);
                workspace_unindex(node);
                ((char *)node->path)[0] = 0;
                release_unlinked(node);
            } else {
                int inode = param_index(node);
                if (inode >= 0 && params[inode].registered && node->path && node->path[0]) {
                    int rc = publish_wsfile(&params[inode].file, 0);
                    if (rc)
                        return rc;
                }
                struct vfs_acl_slot *acl = vfs_acl_local(node, 0);
                if (acl)
                    fl_acl_chmod(acl->bytes, acl->length, node->mode);
                publish_bundle_change(node, 0, 1);
                publish_dir(node);
                notify_change(node, I_ATTRIB, 0);
            }
            return 0;
        }
        if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
            return -EINVAL;
        if (nr == FL_fchmodat) {
            long sr = sock_chmod_path(path, (unsigned)x[2]);
            if (sr != -38)
                return sr;
        } else if (nr == FL_fchownat) {
            long sr = sock_chown_path(path, (unsigned)x[2], (unsigned)x[3]);
            if (sr != -38)
                return sr;
        } else if (nr == FL_unlinkat) {
            long sr = sock_unlink_path(path, trailing_slash);
            if (sr != -38)
                return sr;
        }
        if (nr == FL_unlinkat && installer_public_name(path) && !lookup_link(path)) {
            uint64_t size;
            unsigned mode;
            rc = hub_installer_file(path, 0, &size, &mode);
            if (rc)
                return rc == -ENODEV ? -ENOENT : rc;
            if (mode >> 12 != 8 || !(mode & 4))
                return -EIO;
            if (x[2] || trailing_slash)
                return -ENOTDIR;
            if (mount_busy(path))
                return -EBUSY;
            // Only the parent needs write and search permission. PID 1
            // rechecks the publisher lease and parent on the actual unlink.
            rc = installer_parent_access(path, 3, 0x200);
            if (!rc)
                rc = hub_installer_file(path, 1, NULL, NULL);
            if (!rc) {
                const struct file removed = {.path = path, .size = size, .mode = mode};
                notify_change(&removed, I_DELETE, 0);
            }
            return rc;
        }
        if (security_path(path)) {
            if (nr == FL_unlinkat)
                return -EPERM;
            return nr == FL_fchmodat ? security_chmod_path(path, (unsigned)x[2]) : -EPERM;
        }
        return -2;
    }
    case FL_pselect6: {
        long rc = guest_pselect6(x);
        if (!strcmp(guest_domain(), "u:r:accountmgr:s0")) {
            static unsigned samples[3];
            unsigned n = ++samples[rc < 0 ? 0 : rc == 0 ? 1 : 2];
            if (n == 1 || n == 16 || n == 256) {
                char msg[96];
                snprintf(msg, sizeof msg, "FL_PSELECT accountmgr nfds=%u rc=%ld count=%u\n",
                         (unsigned)x[0], rc, n);
                zx_debug_write(msg, strlen(msg));
            }
        }
        return rc;
    }
    case FL_ppoll:
        return guest_ppoll(x);
    case FL_getsockopt: {
        if (!file)
            return -EBADF;
        if (file != &socket_node)
            return -ENOTSOCK;
        if (x[1] != 1)
            return -EOPNOTSUPP;
        unsigned value, len;
        if (__arch_copy_from_user(&len, (void *)x[4], 4))
            return -EFAULT;
        if ((int)len < 0)
            return -EINVAL;
        int direction = socket_timeout_index(x[2]);
        if (direction >= 0) {
            int64_t t = handles[description(fd)].timeout[direction];
            int64_t tv[2] = {t / 1000000000, t % 1000000000 / 1000};
            if (len > sizeof tv)
                len = sizeof tv;
            return copyout(x[3], tv, len) < 0 || copyout(x[4], &len, 4) < 0 ? -EFAULT : 0;
        }
        if (x[2] == 31 && handles[fd].peer.domain[0]) {
            unsigned need = strlen(handles[fd].peer.domain) + 1;
            if (copyout(x[4], &need, 4) < 0)
                return -EFAULT;
            if (len < need)
                return -ERANGE;
            return copyout(x[3], handles[fd].peer.domain, need) < 0 ? -EFAULT : 0;
        }
        if (x[2] == 17) {
            if (len > 12)
                len = 12;
            return copyout(x[3], handles[fd].peer.ids, len) < 0 || copyout(x[4], &len, 4) < 0 ?
                   -EFAULT : 0;
        }
        if (x[2] == 13) {
            struct ipc28_unix_opts *opts = unix_extra_opts(fd, 0);
            int lv[2] = {opts ? opts->linger_on : 0, opts ? opts->linger_sec : 0};
            if (len > sizeof lv)
                len = sizeof lv;
            return copyout(x[3], lv, len) < 0 || copyout(x[4], &len, 4) < 0 ? -EFAULT : 0;
        }
        switch (x[2]) {
        case 30:
            value = handles[fd].listening;
            break;
        case 38:
            value = handles[fd].netlink ? 15 : 0;
            break;
        case 39:
            value = handles[fd].netlink ? 16 : 1;
            break;
        case 3:
            value = handles[fd].kind;
            break;
        case 4:
            value = 0;
            break;
        case 7:
            value = handles[fd].sndbuf;
            break;
        case 8:
            value = handles[fd].rcvbuf;
            break;
        case 16:
            value = handles[description(fd)].passcred;
            break;
        default: {
            struct ipc28_unix_opts fallback = {0};
            struct ipc28_unix_opts *opts = unix_extra_opts(fd, 0);
            int iv = 0;
            if (!ipc28_unix_opt_get(opts ? opts : &fallback, x[2], &iv)) {
                value = (unsigned)iv;
                break;
            }
            static unsigned miss_samples;
            if (miss_samples++ < 8) {
                char msg[96];
                snprintf(msg, sizeof msg, "FL_GETSOCKOPT level=%lu name=%lu len=%u\n",
                         (unsigned long)x[1], (unsigned long)x[2], len);
                zx_debug_write(msg, strlen(msg));
            }
            return -ENOPROTOOPT;
        }
        }
        if (len > 4)
            len = 4;
        return copyout(x[3], &value, len) < 0 || copyout(x[4], &len, 4) < 0 ? -EFAULT : 0;
    }
    case FL_setsockopt: {
        if (!file)
            return -EBADF;
        if (file != &socket_node)
            return -ENOTSOCK;
        static unsigned opt_logs;
        if (opt_logs++ < 8) {
            char opts[80];
            snprintf(opts, sizeof opts, "FL_SOCKOPT %lu len=%lu\n", x[2], x[4]);
            zx_debug_write(opts, strlen(opts));
        }
        long src = unix_socket_setsockopt(fd, x);
        if (src)
            setsockopt_fail_log(fd, x, src);
        return src;
    }
    case FL_socket:
#ifdef FL_CORE_IMAGES
        if (x[0] == 16 && x[2] == 15 && !fl_private_netns()) {
            int socket_fd = ue_event_socket(x[1], x[2]);
            static unsigned probes;
            if (probes++ < 2) {
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                char line[128];
                snprintf(line, sizeof line, "%s type=%u protocol=%u pid=%u fd=%d\n",
                         ue_log_tag(),
                         (unsigned)x[1], (unsigned)x[2], pid, socket_fd);
                zx_debug_write(line, strlen(line));
            }
            return socket_fd;
        }
#endif
        if (x[0] == 16)
            return inet_open_guest(x);
        if (x[0] != 1)
            return -EAFNOSUPPORT;
        if (x[2] && x[2] != 1)
            return -EPROTONOSUPPORT;
        unsigned skind = (unsigned)x[1] & 15;
        if (skind == 3)
            skind = 2; // Linux unix_create maps AF_UNIX SOCK_RAW to SOCK_DGRAM.
        if (skind != 1 && skind != 2 && skind != 5)
            return -ESOCKTNOSUPPORT;
        {
            int created = new_socket((x[1] & ~15u) | skind);
            if (created < 0)
                return created;
            handles[created].flags |= 2;
            if (create_description_state(created)) {
                close_fd(created);
                return -ENOMEM;
            }
            return created;
        }
    case FL_fcntl:
        if (!file && !installed_linux_fd(fd))
            return -9;
        switch (x[1]) {
        case 0:
        case 1030:
            return duplicate_file(fd, x[2], 0, x[1] == 1030);
        case 1031:
        case 1032:
            return guest_pipe_size(fd, x[1], x[2]);
        case 5: case 6: case 7:
        case 36: case 37: case 38:
            return guest_record_lock(fd, file, x[1], x[2]);
        case 1:
            return !!handles[fd].cloexec;
        case 2:
            handles[fd].cloexec = x[2] & 1;
            return 0;
        case 3:
            return file_status(fd);
        case 4:
            return change_fd_flags(fd, 0xc00, x[2]);
        default:
            return -22;
        }
    case FL_getsockname: {
        if (!file)
            return -9;
        if (file != &socket_node)
            return -88;
        unsigned cap;
        if (__arch_copy_from_user(&cap, (void *)x[2], sizeof cap))
            return -14;
        if ((int)cap < 0)
            return -22;
        // Linux adds a terminator even for a full 108-byte pathname.
        // Abstract addresses include the leading NUL and retain all bytes.
        unsigned char address[111] = {1, 0};
        unsigned n = handles[fd].length;
        if (n > sizeof handles[fd].address)
            n = sizeof handles[fd].address;
        memcpy(address + 2, handles[fd].address, n);
        unsigned size = 2 + n + (address[2] != 0);
        if (cap > size)
            cap = size;
        if (cap && copyout(x[1], address, cap) < 0)
            return -14;
        return copyout(x[2], &size, sizeof size) < 0 ? -14 : 0;
    }
    case FL_getpeername: {
        if (!file)
            return -EBADF;
        if (file != &socket_node)
            return -ENOTSOCK;
        if (handles[fd].netlink) {
            // netlink_getname(peer=1) returns sizeof(sockaddr_nl)=12 with
            // dst_portid/dst_group (zero for an unconnected netlink socket).
            struct { uint16_t family, pad; uint32_t port, groups; } nl = {16, 0, 0, 0};
            unsigned cap;
            if (__arch_copy_from_user(&cap, (void *)x[2], 4))
                return -EFAULT;
            if ((int)cap < 0)
                return -EINVAL;
            unsigned size = sizeof nl, take = cap < size ? cap : size;
            if (take && copyout(x[1], &nl, take) < 0)
                return -EFAULT;
            return copyout(x[2], &size, 4) < 0 ? -EFAULT : 0;
        }
        if (!handles[fd].connected)
            return -ENOTCONN;
        unsigned cap;
        if (__arch_copy_from_user(&cap, (void *)x[2], 4))
            return -EFAULT;
        if ((int)cap < 0)
            return -EINVAL;
        unsigned char address[4] = {1, 0, 0, 0};
        unsigned size = 2, take = cap < size ? cap : size;
        if (take && copyout(x[1], address, take) < 0)
            return -EFAULT;
        return copyout(x[2], &size, 4) < 0 ? -EFAULT : 0;
    }
    case FL_bind:
    case FL_connect: {
        if (!file)
            return -EBADF;
        if (file != &socket_node)
            return -ENOTSOCK;
        unsigned char address[111] = {0};
        if (x[2] < 2 || x[2] > 110)
            return -EINVAL;
        if (__arch_copy_from_user(address, (void *)x[1], x[2]))
            return -EFAULT;
        if (address[0] != 1 || address[1])
            return -EINVAL;
        if (x[2] == 2) {
            if (handles[fd].kind != 2 || nr != FL_bind)
                return -22;
            return unix_dgram_autobind(fd);
        }
        size_t n = x[2] - 2;
        if (address[2])
            n = unix_bounded_strlen((const char *)address + 2, x[2] - 2);
        if (!handles[fd].unix_netns && handles[fd].kind == 1 && tee_address(address + 2, n)) {
            if (handles[fd].connected)
                return -EISCONN;
            if (handles[fd].listener || handles[fd].listening)
                return -EINVAL;
            if (nr == FL_connect) {
                if (!security_stream_connect(guest_domain(), HUB_TEE_DOMAIN))
                    return -EACCES;
                handles[fd].connected = hub_tee_connect(&handles[fd].spawn_control, &handles[fd].peer);
                if (!handles[fd].connected)
                    return -ECONNREFUSED;
                int rc = publish_peer_cmdline(handles[fd].spawn_control);
                if (rc) {
                    zx_handle_close(handles[fd].spawn_control);
                    zx_handle_close(handles[fd].connected);
                    handles[fd].spawn_control = handles[fd].connected = 0;
                    handles[fd].peer = (struct peer_info){0};
                    return rc;
                }
                handles[fd].spawn_side = 3;
                return 0;
            }
            if (!tee_listener_access())
                return -EACCES;
            if (handles[fd].length)
                return -EINVAL;
        }
        if (handles[fd].kind == 1 && !strcmp((char *)address + 2, spawn_address)) {
            if (!spawn_access(nr == FL_bind))
                return -13;
            if (handles[fd].connected)
                return -106;
            if (nr == FL_connect) {
                handles[fd].connected = hub_spawn_connect(&handles[fd].spawn_control);
                if (!handles[fd].connected)
                    return -111;
                handles[fd].spawn_side = 1;
                spawn_endpoint_event("connect", fd);
                return 0;
            }
        }
        if (handles[fd].kind == 1 &&
            !strcmp((char *)address + 2, "/dev/unix/socket/paramservice")) {
            if (nr == FL_connect) {
                if (handles[fd].connected)
                    return -EISCONN;
                if (handles[fd].listening || handles[fd].listener)
                    return -EINVAL;
                zx_handle_t ctrl = 0;
                struct peer_info server_peer;
                zx_handle_t endpoint =
                    hub_unix_connect_peer((char *)address + 2, &ctrl, &server_peer);
                if (!endpoint) {
                    if (ctrl)
                        zx_handle_close(ctrl);
                    struct hub_sock_info si;
                    return hub_sock_stat((const char *)address + 2, &si) == 0 ?
                           -ECONNREFUSED : -ENOENT;
                }
                handles[fd].connected = endpoint;
                handles[fd].spawn_control = ctrl;
                handles[fd].peer = server_peer;
                zx_debug_write("FL_PARAM endpoint\n", 18);
                struct bms_param_watch *watch = &handles[description(fd)].bms_watch;
                if (!strcmp(guest_domain(), "u:r:foundation:s0"))
                    watch->state = BMS_IDLE;
                else if (!strcmp(guest_domain(), "u:r:sceneboard_hap:s0"))
                    watch->boot = BOOT_LAUNCHER;
                else if (exe_path && !strcmp(guest_domain(), "u:r:appspawn:s0") &&
                         !strcmp(exe_path, "/system/bin/appspawn"))
                    watch->boot = BOOT_SPAWN;
                else if (exe_path && !strcmp(guest_domain(), "u:r:samgr:s0") &&
                         !strcmp(exe_path, "/system/bin/samgr"))
                    watch->boot = BOOT_SAMGR;
                else if (exe_path && !strcmp(exe_path, "/system/bin/xlogcat"))
                    watch->boot = BOOT_XLOGCAT;
                return 0;
            }
            if (handles[fd].length || handles[fd].listener)
                return -EINVAL;
            zx_handle_t endpoint = hub_endpoint((char *)address + 2, 2);
            if (!endpoint)
                return -EADDRINUSE;
            handles[fd].listener = endpoint;
            handles[fd].mode = guest_creation_mode(0777);
            guest_access_ids(1, &handles[fd].uid, &handles[fd].gid);
            size_t plen = unix_bounded_strlen((const char *)address + 2, 108);
            int prc = hub_sock_bind((const char *)address + 2, handles[fd].mode,
                                    handles[fd].uid, handles[fd].gid, NULL);
            if (prc && prc != -19) {
                zx_handle_close(handles[fd].listener);
                handles[fd].listener = 0;
                return prc;
            }
            memcpy(handles[fd].address, address + 2, plen);
            handles[fd].length = plen;
            zx_debug_write("FL_PARAM endpoint\n", 18);
            return 0;
        }
        if (handles[fd].kind == 2) {
            size_t raw_n = x[2] - 2;
            size_t path_n = address[2] ? unix_bounded_strlen((const char *)address + 2, raw_n) : raw_n;
            if (path_n > sizeof handles[fd].address)
                path_n = sizeof handles[fd].address;
            char key[110] = {0}, resolved[512] = {0};
            int arc = unix_datagram_addr_key(handles[fd].unix_netns, address + 2, raw_n, key, resolved);
            if (arc)
                return arc;
            if (nr == FL_bind) {
                if (handles[fd].datagram || handles[fd].length)
                    return -22;
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                const char *domain = guest_domain();
                if (address[2]) {
                    const char *owner = datagram_service(resolved) == 1 ? "u:r:hilogd:s0" : "u:r:hiview:s0";
                    if (datagram_service(resolved) && (uid || (*domain && strcmp(domain, "u:r:init:s0"))) &&
                        strcmp(domain, owner))
                        return -13;
                }
                handles[fd].datagram = hub_endpoint(key, 1);
                if (!handles[fd].datagram)
                    return -98;
                if (address[2]) {
                    handles[fd].mode = guest_creation_mode(0777);
                    guest_access_ids(1, &handles[fd].uid, &handles[fd].gid);
                    // Publish an S_IFSOCK inode in the per-VM hub for pathname
                    // sockets. Abstract names never create filesystem inodes.
                    int brc = hub_sock_bind(resolved, handles[fd].mode,
                                            handles[fd].uid, handles[fd].gid, NULL);
                    if (brc && brc != -19) {
                        zx_handle_close(handles[fd].datagram);
                        handles[fd].datagram = 0;
                        return brc;
                    }
                }
                if (address[2]) {
                    // Store canonical pathname so local sock_handle_path and
                    // getsockname agree with hub_sock_bind's normalized key.
                    size_t rlen = strlen(resolved);
                    memcpy(handles[fd].address, resolved, rlen);
                    handles[fd].length = rlen;
                } else {
                    memcpy(handles[fd].address, address + 2, path_n);
                    handles[fd].length = path_n;
                }
                return 0;
            }
            zx_handle_t target = hub_endpoint(key, 0);
            if (!target)
                return -2;
            int abrc = handles[description(fd)].passcred ? unix_dgram_autobind(fd) : 0;
            if (abrc) {
                zx_handle_close(target);
                return abrc;
            }
            if (handles[fd].connected)
                zx_handle_close(handles[fd].connected);
            handles[fd].connected = target;
            handles[fd].connected_hilog = address[2] && datagram_service(resolved) == 1;
            return 0;
        }
        if (nr == FL_connect && handles[fd].connected)
            return -EISCONN;
        if (nr == FL_connect && (handles[fd].listening || handles[fd].listener))
            return -EINVAL;
        char stream_key[110] = {0}, stream_store[110] = {0};
        size_t stream_store_len = 0;
        int stream_key_ok = 0;
        if (handles[fd].kind != 2 && x[2] >= 2 && x[2] <= 110) {
            int src = stream_addr_canonical(handles[fd].unix_netns, address + 2, x[2] - 2,
                                            stream_key, stream_store, &stream_store_len);
            if (src)
                return src;
            stream_key_ok = 1;
        }
        if (stream_key_ok && address[2] && !strcmp(stream_store, FL_VTEST_PATH)) {
#if FL_HOST_DISPLAY
            unsigned pid, uid, gid;
            guest_ids(&pid,&uid,&gid);
            if (nr != FL_connect || fl_renderer_slot(guest_domain(),uid) < 0)
                return -EACCES;
#else
            if (nr != FL_connect || strcmp(guest_domain(), "u:r:render_service:s0"))
                return -EACCES;
#endif
            if (handles[fd].connected)
                return -EISCONN;
            handles[fd].connected = hub_endpoint(stream_store, 0);
            if (!handles[fd].connected)
                return -ECONNREFUSED;
            handles[fd].spawn_side = FL_VTEST_STREAM;
            return 0;
        }
        const char *cmp_addr = stream_key_ok ? stream_store : (const char *)(address + 2);
        size_t cmp_len = stream_key_ok ? stream_store_len : n;
        FOR_OPEN_FD(int, i, 3) {
            if (i == fd || handles[i].file != &socket_node || handles[i].length != cmp_len ||
                (!address[2] && handles[i].unix_netns != handles[fd].unix_netns) ||
                memcmp(handles[i].address, cmp_addr, cmp_len))
                continue;
            if (nr == FL_bind)
                return -EADDRINUSE;
            if (handles[i].kind != handles[fd].kind)
                return -EPROTOTYPE;
            if (!handles[i].listening || handles[i].kind == 2)
                return -ECONNREFUSED;
            if (handles[i].pending)
                return -EAGAIN;
            if (handles[fd].connected)
                return -EISCONN;
            if (address[2] && handles[i].mode) {
                struct file sf = {0};
                sf.mode = handles[i].mode;
                if (access_mode_as(&sf, 2, 0x200, handles[i].uid, handles[i].gid))
                    return -EACCES;
            }
            if (zx_socket_create(0, &handles[fd].connected, &handles[i].pending))
                return -ENOMEM;
            if ((handles[i].kind == 1 || handles[i].kind == 5) &&
                zx_socket_create(ZX_SOCKET_DATAGRAM, &handles[fd].spawn_control,
                                 &handles[i].spawn_control)) {
                zx_handle_close(handles[fd].connected);
                zx_handle_close(handles[i].pending);
                handles[fd].connected = handles[i].pending = 0;
                return -ENOMEM;
            }
            guest_ids(&handles[fd].peer.ids[0], &handles[fd].peer.ids[1],
                      &handles[fd].peer.ids[2]);
            strcpy(handles[fd].peer.domain, guest_domain());
            zx_object_signal(handles[i].event, 0, ZX_USER_SIGNAL_0);
            return 0;
        }
        if (nr == FL_connect) {
            // Cross-process pathname/abstract stream connect through hub's type-2
            // listener channel, keyed identically to bind/listen.
            if (!stream_key_ok)
                return -ENOENT;
            int st_rc = -2;
            if (address[2]) {
                struct hub_sock_info si;
                st_rc = hub_sock_stat(stream_key, &si);
                if (st_rc == -ENOENT || st_rc == -2)
                    return -ENOENT;
                if (!st_rc && access_mode_as(&(struct file){.mode = si.mode & 07777},
                                             2, 0x200, si.uid, si.gid))
                    return -EACCES;
            }
            zx_handle_t ctrl = 0;
            struct peer_info server_peer;
            zx_handle_t endpoint = hub_unix_connect_peer(stream_key, &ctrl, &server_peer);
            if (!endpoint) {
                if (ctrl)
                    zx_handle_close(ctrl);
                return (address[2] && st_rc == 0) ? -ECONNREFUSED : -ENOENT;
            }
            handles[fd].connected = endpoint;
            handles[fd].spawn_control = ctrl;
            handles[fd].peer = server_peer;
            return 0;
        }
        if (handles[fd].length || handles[fd].listener)
            return -EINVAL;
        handles[fd].mode = guest_creation_mode(0777);
        guest_access_ids(1, &handles[fd].uid, &handles[fd].gid);
        if (address[2]) {
            // Publish an S_IFSOCK inode in the per-VM hub so any runner can
            // lstat, statfs, relabel, chmod/chown and unlink this pathname.
            if (hub_sock_bind(stream_store, handles[fd].mode,
                              handles[fd].uid, handles[fd].gid, NULL) == -98)
                return -EADDRINUSE;
        }
        memcpy(handles[fd].address, stream_store, stream_store_len);
        handles[fd].length = stream_store_len;
        return 0;
    }
    case FL_shutdown: {
        if (!file)
            return -EBADF;
        if (file != &socket_node || handles[fd].pipe_end)
            return -ENOTSOCK;
        if (handles[fd].netlink)
            return -EOPNOTSUPP; // netlink .shutdown = sock_no_shutdown
        unsigned desc = description(fd);
        int how = (int)x[1];
        // Linux net/unix/af_unix.c unix_shutdown: only how outside 0..2 fails
        // with EINVAL. Unconnected AF_UNIX sockets return 0 and set shutdown
        // flags (ENOTCONN is TCP inet_shutdown behavior, not AF_UNIX).
        if (how != 0 && how != 1 && how != 2)
            return -EINVAL;
        zx_handle_t conn = handles[fd].connected ? handles[fd].connected : handles[desc].connected;
        if (how == 1 || how == 2) {
            if (handles[fd].kind != 2 && conn) {
                long rc = socket_disposition_status(zx_socket_set_disposition(
                    conn, ZX_SOCKET_DISPOSITION_WRITE_DISABLED, 0));
                if (rc)
                    return rc;
            }
            handles[desc].wr_shutdown = 1;
            handles[fd].wr_shutdown = 1;
        }
        if (how == 0 || how == 2) {
            handles[desc].rd_shutdown = 1;
            handles[fd].rd_shutdown = 1;
        }
        return 0;
    }
    case FL_listen:
        if (!file)
            return -EBADF;
        if (file != &socket_node)
            return -ENOTSOCK;
        if ((handles[fd].kind != 1 && handles[fd].kind != 5) || handles[fd].netlink)
            return -EOPNOTSUPP;
        if (!handles[fd].length || handles[fd].connected)
            return -EINVAL;
        if (tee_listener_socket(fd) && !handles[fd].listener) {
            if (!tee_listener_access())
                return -EACCES;
            handles[fd].listener = hub_endpoint(HUB_TEE_SOCKET, 2);
            if (!handles[fd].listener)
                return -EADDRINUSE;
            zx_debug_write("FL_TEE_SOCKET listen\n", 21);
        }
        if (spawn_socket(fd) && !handles[fd].listener) {
            if (!spawn_access(1))
                return -13;
            handles[fd].listener = hub_endpoint(spawn_address, 2);
            if (!handles[fd].listener)
                return -98;
            spawn_endpoint_event("listen", -1);
        }
        if (!handles[fd].listener && !handles[fd].netlink &&
            (handles[fd].kind == 1 || handles[fd].kind == 5) && handles[fd].length) {
            // Generic pathname/abstract stream listener on the same hub type-2
            // endpoint protocol already used by paramservice (close_fd, accept,
            // poll_lookup and wait_object all handle handles[fd].listener).
            char lkey[110], lstore[110];
            size_t lslen = 0;
            if (!stream_addr_canonical(handles[fd].unix_netns, (const unsigned char *)handles[fd].address,
                                       handles[fd].length, lkey, lstore, &lslen)) {
                zx_handle_t ep = hub_endpoint(lkey, 2);
                if (!ep)
                    return -EADDRINUSE;
                handles[fd].listener = ep;
            }
        }
        handles[fd].listening = 1;
        return 0;
    case FL_accept:
    case FL_accept4: {
        unsigned aflags = nr == FL_accept4 ? (unsigned)x[3] : 0;
        long arc = -EBADF;
        int nb = 0, tee = 0;
        zx_handle_t lch = 0;
        zx_handle_t conn = 0, ctrl = 0;
        struct peer_info cpeer = {0};
        if (nr == FL_accept4 && (aflags & ~(0x80000u | 0x800u))) {
            arc = -EINVAL;
            goto accept_err;
        }
        if (!file) {
            arc = -EBADF;
            goto accept_err;
        }
        if (file != &socket_node) {
            arc = -ENOTSOCK;
            goto accept_err;
        }
        nb = !!(file_status(fd) & 0x800) || !!(aflags & 0x800);
        if (handles[fd].netlink || (handles[fd].kind != 1 && handles[fd].kind != 5)) {
            arc = -EOPNOTSUPP;
            goto accept_err;
        }
        if (!handles[fd].listening) {
            arc = -EINVAL;
            goto accept_err;
        }
        tee = tee_listener_socket(fd);
        if (tee && !tee_listener_access()) {
            arc = -EACCES;
            goto accept_err;
        }
        lch = handles[fd].listener;
        for (;;) {
            if (handles[fd].pending) {
                conn = handles[fd].pending;
                handles[fd].pending = 0;
                ctrl = handles[fd].spawn_control;
                handles[fd].spawn_control = 0;
                cpeer = handles[fd].peer;
                if (handles[fd].event)
                    zx_object_signal(handles[fd].event, ZX_USER_SIGNAL_0, 0);
                break;
            }
            if (lch) {
                uint32_t bytes = 0, n = 0;
                zx_handle_t pair[2] = {0, 0};
                struct peer_info pi;
                int zrc = zx_channel_read(lch, 0, &pi, pair, sizeof pi, 2, &bytes, &n);
                if (!zrc) {
                    if (bytes == sizeof pi && n == 2u && pair[0] && pair[1]) {
                        conn = pair[0];
                        ctrl = pair[1];
                        cpeer = pi;
                        break;
                    }
                    if (pair[0])
                        zx_handle_close(pair[0]);
                    if (pair[1])
                        zx_handle_close(pair[1]);
                    continue;
                }
                if (pair[0])
                    zx_handle_close(pair[0]);
                if (pair[1])
                    zx_handle_close(pair[1]);
                if (zrc == ZX_ERR_SHOULD_WAIT || zrc == ZX_ERR_TIMED_OUT)
                    goto accept_wait;
                if (zrc == ZX_ERR_BAD_HANDLE || zrc == ZX_ERR_ACCESS_DENIED)
                    arc = -EBADF;
                else
                    arc = -ECONNABORTED;
                goto accept_err;
            }
        accept_wait:
            if (nb) {
                arc = -EAGAIN;
                goto accept_err;
            }
            {
                zx_handle_t interrupt = 0, evh = handles[fd].event;
                int prc = fl_poll_begin(0, 0, 0, &interrupt);
                if (prc) {
                    arc = prc;
                    goto accept_err;
                }
                if (evh)
                    zx_object_signal(evh, ZX_USER_SIGNAL_0, 0);
                int64_t tmo = handles[description(fd)].timeout[0];
                zx_time_t deadline = tmo > 0 ? zx_deadline_after(tmo) : ZX_TIME_INFINITE;
                zx_wait_item_t waits[3];
                size_t nw = 0;
                if (lch)
                    waits[nw++] = (zx_wait_item_t){lch, ZX_CHANNEL_READABLE, 0};
                if (evh)
                    waits[nw++] = (zx_wait_item_t){evh, ZX_USER_SIGNAL_0, 0};
                waits[nw++] = (zx_wait_item_t){interrupt, ZX_USER_SIGNAL_0, 0};
                guest_wait_unlock();
                int wrc = zx_object_wait_many(waits, nw, deadline);
                guest_wait_lock();
                int caught = fl_poll_interrupted();
                (void)fl_poll_end(caught ? -EINTR : 0);
                if (by_fd(fd) != &socket_node || !handles[fd].listening ||
                    handles[fd].listener != lch || handles[fd].event != evh) {
                    arc = -EBADF;
                    goto accept_err;
                }
                if (caught) {
                    arc = -EINTR;
                    goto accept_err;
                }
                if (wrc == ZX_ERR_TIMED_OUT && tmo > 0) {
                    arc = -EAGAIN;
                    goto accept_err;
                }
            }
        }
        if (x[1]) {
            unsigned short family = 1;
            unsigned len = 2;
            if (copyout(x[1], &family, 2) < 0 || copyout(x[2], &len, 4) < 0) {
                arc = -EFAULT;
                goto accept_conn_err;
            }
        }
        {
            int other = new_socket(1 | (aflags & (0x80000u | 0x800u)));
            if (other < 0) {
                arc = other;
                goto accept_conn_err;
            }
            handles[other].kind = handles[fd].kind;
            handles[other].unix_netns = handles[fd].unix_netns;
            handles[other].flags |= 2;
            handles[other].peer = cpeer;
            handles[other].connected = conn;
            handles[other].spawn_control = ctrl;
            conn = ctrl = 0;
            if (create_description_state(other)) {
                close_fd(other);
                arc = -ENOMEM;
                goto accept_err;
            }
            if (spawn_socket(fd) || tee) {
                handles[other].spawn_side = tee ? 4 : 2;
                if (!tee)
                    spawn_endpoint_event("accept", other);
            } else if (lch) {
                zx_debug_write("FL_PARAM accepted\n", 18);
            }
            if (handles[fd].event)
                zx_object_signal(handles[fd].event, ZX_USER_SIGNAL_0, 0);
            return other;
        }
    accept_conn_err:
        if (conn)
            zx_handle_close(conn);
        if (ctrl)
            zx_handle_close(ctrl);
    accept_err:
        if (arc < 0 && !(arc == -EAGAIN && nb)) {
            static _Atomic unsigned accept_err_samples;
            unsigned sample = atomic_fetch_add_explicit(&accept_err_samples, 1, memory_order_relaxed) + 1;
            if (sample <= 32) {
                unsigned cur_pid, auid, agid;
                char msg[160];
                guest_ids(&cur_pid, &auid, &agid);
                int len = snprintf(msg, sizeof msg,
                                   "FL_ACCEPT_ERR pid=%u fd=%d kind=%u nb=%d rc=%ld listener=%x\n",
                                   cur_pid, fd, handles[fd].kind, nb, arc, (unsigned)lch);
                if (len > 0)
                    zx_debug_write(msg, (size_t)len < sizeof msg ? (size_t)len : sizeof msg - 1);
            }
        }
        return arc;
    }
    case FL_sendto:
    case FL_recvfrom:
    case FL_sendmsg:
    case FL_recvmsg:
    case FL_readv:
    case FL_writev:
    case FL_read:
    case FL_write: {
        int vector = nr == FL_readv || nr == FL_writev;
        int message = nr == FL_sendmsg || nr == FL_recvmsg;
        int addressed = nr == FL_sendto || nr == FL_recvfrom;
        int reading = nr == FL_read || nr == FL_readv || nr == FL_recvmsg || nr == FL_recvfrom;
        if (file != &socket_node)
            return addressed || message ? -88 : -38;
        if ((message || addressed) &&
            ((handles[fd].kind != 1 && handles[fd].kind != 5 && !handles[fd].paired) ||
             handles[fd].pipe_end))
            return -88;
        if (!handles[fd].connected)
            return -107;
        struct spawn_read_trace trace = {0};
        if (reading && (handles[fd].spawn_side == 1 || handles[fd].spawn_side == 2)) {
            trace.side = handles[fd].spawn_side;
            trace.start = zx_clock_get_monotonic();
            trace.open_flags = file_status(fd);
            trace.flags = message ? x[2] : addressed ? x[3] : 0;
            trace.timeout = handles[description(fd)].timeout[0];
        }
        if (reading && handles[description(fd)].rd_shutdown)
            return spawn_read_result(&trace, fd, nr, "shutdown", 0, 0);
        if (!reading && handles[description(fd)].wr_shutdown)
            return -EPIPE;
        if (handles[fd].pipe_end && handles[fd].pipe_end != (reading ? 1u : 2u))
            return -9;
        struct message m = {.nvec = 1};
        struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
        struct vector *vec = list.small;
        vec[0] = (struct vector){x[1], x[2]};
        int record = handles[fd].kind == 5 || handles[fd].kind == 2;
        unsigned flags = unix_io_flags(message ? x[2] : addressed ? x[3] : 0, reading, record);
        if (flags & FL_UNIX_OOB)
            return -EOPNOTSUPP;
        unsigned options = flags & FL_UNIX_PEEK ? ZX_SOCKET_PEEK : 0;
        if (message) {
            if (__arch_copy_from_user(&m, (void *)x[1], sizeof m))
                return -14;
            if (m.nvec > 1024)
                return -90;
        } else if (vector) {
            m.vec = x[1];
            m.nvec = x[2];
        }
        if (message || vector) {
            int rc = import_io_vectors(&list, m.vec, m.nvec);
            if (rc)
                return rc;
            vec = list.v;
        }
        // Drain immediately available bytes without dropping the VM gate
        // and re-entering through the interrupt wait for each chunk.
        if (nr == FL_read && handles[fd].spawn_side == FL_VTEST_STREAM && !record) {
            long result;
            if (vtest_drain(handles[fd].connected, vec, &result))
                return result;
        }
        // Scalar vtest I/O has no imported iovec. Batch large transfers
        // without changing the atomic write limit for pipes.
        if (!message && !vector && handles[fd].spawn_side == FL_VTEST_STREAM)
            list.bytes = x[2] < 65536 ? x[2] : 65536;
        char local[4096], *bytes = local;
        char *allocated __attribute__((cleanup(drop_stream_buffer))) = NULL;
        size_t capacity = sizeof local;
        if (list.bytes > capacity) {
            capacity = list.bytes < 262144 ? list.bytes : 262144;
            bytes = allocated = malloc(capacity);
            if (!bytes)
                return -12;
        }
        size_t actual = 0, n = 0, seq_full_return = 0;
        for (size_t i = 0; i < m.nvec && n < capacity; ++i) {
            size_t k = vec[i].len < capacity - n ? vec[i].len : capacity - n;
            if (!reading && socket_payload_in(fd, nr, x, "stream", i, bytes + n, vec[i].ptr, k))
                return -14;
            n += k;
        }
        if (!reading) {
            unsigned obs_pid = 0, obs_uid = 0, obs_gid = 0;
            guest_ids(&obs_pid, &obs_uid, &obs_gid);
            hilog_observe_socket_bytes((const uint8_t *)bytes, n, obs_pid, 1);
        }
        if (!n)
            return spawn_read_result(&trace, fd, nr, "empty", 0, 0);
        zx_time_t deadline = 0;
        if (!(file_status(fd) & 0x800) && !(flags & 0x40)) {
            int64_t t = handles[description(fd)].timeout[!reading];
            deadline = t ? zx_deadline_after(t) : ZX_TIME_INFINITE;
            zx_signals_t mask = !reading ? ZX_SOCKET_WRITABLE : ZX_SOCKET_READABLE;
            zx_handle_t connected = handles[fd].connected;
            zx_time_t start = trace.side ? zx_clock_get_monotonic() : 0;
            int wrc = socket_wait_io(connected, mask, deadline, 0, trace.side ? &trace.times : NULL);
            if (trace.side) {
                trace.waited = 1;
                trace.wait = zx_clock_get_monotonic() - start;
                trace.wrc = wrc;
            }
            if (wrc == FL_DGRAM_INTERRUPTED)
                return -EINTR;
            if (reading && wrc == ZX_ERR_TIMED_OUT && handles[fd].connected == connected &&
                handles[description(fd)].bms_watch.boot) {
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                boot_param_timeout(&handles[description(fd)].bms_watch, pid, zx_clock_get_monotonic() / 1000000);
            }
            if (handles[fd].connected != connected)
                return -EBADF;
            if (wrc == ZX_ERR_TIMED_OUT)
                return spawn_read_result(&trace, fd, nr, "wait", wrc, -EAGAIN);
            if (wrc == ZX_ERR_PEER_CLOSED && !reading)
                return -EPIPE;
            if (wrc == ZX_ERR_NO_MEMORY)
                return -ENOMEM;
            if (wrc && wrc != ZX_ERR_PEER_CLOSED && wrc != ZX_ERR_SHOULD_WAIT)
                return -EIO;
        }
        if (handles[fd].pipe_end == 2 && n <= 4096) {
            int rc = pipe_write_room(fd, n);
            if (rc)
                return rc;
        }
        zx_handle_t control = handles[fd].spawn_control;
        int tee_stream = 0;
#ifdef FL_TEE_SIM
        tee_stream = handles[fd].spawn_side == 3 || handles[fd].spawn_side == 4;
#endif
        // vtest v0 carries bytes only. There is no peer rights channel.
        int vtest = handles[fd].spawn_side == FL_VTEST_STREAM;
        if (vtest && !reading && m.controllen)
            return -EOPNOTSUPP;
        int framed = !vtest && !tee_stream && !handles[fd].pipe_end;
        struct rights_envelope *outgoing = NULL;
        struct stream_guard stream_guard __attribute__((cleanup(drop_stream_guard))) = {fd, !reading, 0};
        if (!reading && framed) {
            int locked = stream_lock(&stream_guard, deadline);
            if (locked)
                return locked;
            int rights_error;
            outgoing = rights_prepare_send(fd, &m, &rights_error);
            if (!outgoing)
                return rights_error;
        }
        if (!reading && tee_stream && m.controllen) {
#ifdef FL_TEE_SIM
            if (handles[fd].spawn_side != 4)
                return -EOPNOTSUPP;
            int sent = send_tc_rights(control, &m);
            if (sent < 0)
                return sent;
#else
            return -EOPNOTSUPP;
#endif
        }
        if (reading && framed) {
            zx_time_t start = trace.side ? zx_clock_get_monotonic() : 0;
            int locked = stream_lock(&stream_guard, deadline);
            if (trace.side)
                trace.lock = zx_clock_get_monotonic() - start;
            if (locked)
                return spawn_read_result(&trace, fd, nr, "lock", locked, locked);
            if (trace.side)
                start = zx_clock_get_monotonic();
            int limited = rights_limit_read(&stream_guard, flags, &n, deadline);
            if (trace.side)
                trace.frame = zx_clock_get_monotonic() - start;
            if (limited)
                return spawn_read_result(&trace, fd, nr, "frame", limited, limited);
        }
        int rc = reading ? zx_socket_read(handles[fd].connected, options, bytes, n, &actual)
                         : zx_socket_write(handles[fd].connected, 0, bytes, n, &actual);
        if (!reading && framed) {
            int frame_status = rights_finish_send(fd, control, outgoing, actual, rc);
            outgoing = NULL;
            if (frame_status == -EPIPE && !rc) {
                zx_handle_close(handles[fd].connected);
                handles[fd].connected = 0;
                return -EPIPE;
            }
        }
        if (!reading && tee_stream && handles[fd].spawn_side == 4 &&
            control && (actual || m.controllen)) {
            // Ancillary data belongs to byte zero. Never let a subsequent
            // write pick up a staged handle if the first write failed.
            zx_handle_close(control);
            handles[fd].spawn_control = 0;
            if (m.controllen && (rc || !actual)) {
                zx_handle_close(handles[fd].connected);
                handles[fd].connected = 0;
                return -EPIPE;
            }
        }
        // Sample the busy socket path without logging every read and write.
        static _Atomic unsigned transfers;
        unsigned sample = rc ? 0 : atomic_fetch_add_explicit(&transfers, 1, memory_order_relaxed) + 1;
        if (sample && (sample <= 8 || !(sample & (sample - 1)))) {
            char line[96];
            snprintf(line, sizeof line, "FL_STREAM fd=%d op=%ld size=%zu sample=%u\n", fd, nr, actual, sample);
            zx_debug_write(line, strlen(line));
        }
        if (rc == ZX_ERR_SHOULD_WAIT)
            return spawn_read_result(&trace, fd, nr, "socket", rc, -EAGAIN);
        if (rc == ZX_ERR_PEER_CLOSED)
            return reading ? spawn_read_result(&trace, fd, nr, "socket", rc, 0) : -32;
        if (rc == ZX_ERR_BAD_STATE)
            return reading ? spawn_read_result(&trace, fd, nr, "socket", rc, 0) : -32;
        if (rc)
            return -5;
        struct bms_param_watch *watch = &handles[description(fd)].bms_watch;
        if (!options && (watch->boot || watch->state != BMS_OFF)) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            size_t size = !reading && actual != n ? 0 : actual;
            if (watch->boot)
                boot_param_observe(watch, pid, reading, bytes, size, zx_clock_get_monotonic() / 1000000);
            else
                bms_param_observe(watch, pid, reading, bytes, size);
        }
        if (!reading && nr == FL_sendmsg && handles[fd].spawn_side == 1 && actual == n &&
            !strcmp(guest_domain(), "u:r:foundation:s0")) {
            spawn_control_event(fd, bytes, actual);
            static unsigned traced;
            const char *kind = traced < 3 ? spawn_request_class(bytes, actual) : NULL;
            if (kind && !strcmp(kind, "empty")) {
                ++traced;
                pending_bms_topic = "spawn empty";
            }
        }
        // OpenHarmony AppSpawnResponseMsg (packed): the header retains the
        // original request length. Only inspect a complete MSG_APP_SPAWN
        // reply, and never log a name, message identifier, PID or payload.
        if (!reading && handles[fd].spawn_side == 2 && n == 292 && actual == n &&
            !strcmp(guest_domain(), "u:r:appspawn:s0")) {
            uint32_t magic, type;
            memcpy(&magic, bytes, 4);
            memcpy(&type, bytes + 4, 4);
            if (magic == 0xef201234 && type == 0) {
                int32_t result;
                memcpy(&result, bytes + 276, 4);
                static unsigned replies;
                unsigned seq = ++replies;
                if (seq <= 32 || !(seq & (seq - 1))) {
                    char line[96];
                    snprintf(line, sizeof line, "FL_APPSPAWN_RESULT result=%d samples=%u\n",
                             result, seq);
                    zx_debug_write(line, strlen(line));
                }
            }
        }
        if (reading) {
            zx_handle_t incoming __attribute__((cleanup(spawn_drop))) = 0;
            if (actual && control && handles[fd].spawn_side == 3) {
                if (options && !zx_object_wait_one(control, ZX_SOCKET_READABLE, 0, NULL))
                    return -EOPNOTSUPP;
                if (!options) {
                    incoming = control;
                    handles[fd].spawn_control = 0;
                }
            }
            struct rights_envelope *pending = framed ? handles[description(fd)].rights_pending : NULL;
            // rights_finish_read releases pending. Capture the frame size
            // before that, including for PEEK, which never drains the tail.
            size_t frame = record && framed ? stream_remaining(fd) : 0;
            if (record && !frame && pending)
                frame = pending->size;
            if (record)
                seq_full_return = unix_record_result(flags, actual, frame);
            int waitall = (flags & FL_UNIX_WAITALL) && !options && handles[fd].kind == 1 &&
                          !incoming && !(pending && pending->count) &&
                          actual < (message ? list.bytes : x[2]);
            long copied = scatter_io(vec, m.nvec, bytes, actual);
            if (copied < 0 || (size_t)copied != actual) {
                if (framed && !options)
                    rights_finish_read(fd, &m, 0, flags, actual, 0, 0);
                return copied;
            }
            if (message) {
                size_t room = m.controllen;
                m.namelen = m.controllen = 0;
                m.flags = unix_recv_flags(flags, actual < frame);
                int received = 0;
                if (framed) {
                    received = rights_finish_read(fd, &m, room, flags, actual, 1, !!options);
                    if (received < 0)
                        return received;
                }
                if (record && !options && stream_remaining(fd))
                    unix_seq_drain(fd);
                if (incoming) {
#ifdef FL_TEE_SIM
                    received = recv_tc_rights(incoming, &m, room, flags);
                    if (received < 0)
                        return received;
#endif
                }
                if (copyout(x[1], &m, sizeof m) < 0) {
                    if (framed)
                        rights_revoke_message(&m);
                    else if (received)
                        close_fd(received);
                    return -14;
                }
            } else {
                if (framed) {
                    int consumed = rights_finish_read(fd, &m, 0, flags, actual, 0, !!options);
                    if (consumed)
                        return consumed;
                }
                if (record && !options && stream_remaining(fd))
                    unix_seq_drain(fd);
                if (nr == FL_recvfrom && x[4]) {
                    unsigned unnamed = 0;
                    if (copyout(x[5], &unnamed, sizeof unnamed) < 0)
                        return -14;
                }
            }
            if (!options && handles[fd].spawn_side == 2 &&
                !strcmp(guest_domain(), "u:r:appspawn:s0")) {
                spawn_control_event(fd, bytes, actual);
                const char *kind = spawn_request_class(bytes, actual);
                if (kind) {
                    static unsigned requests;
                    unsigned seq = ++requests;
                    const char *user, *instance;
                    const char *target = spawn_target(bytes, actual, &user, &instance);
                    // Sparse global samples miss the first desktop launches during
                    // bulk installation. Also sample each known boot target separately.
                    static unsigned scene, launcher, systemui, guide, provision;
                    unsigned targeted = !strcmp(target, "scene") ? ++scene :
                                        !strcmp(target, "launcher") ? ++launcher :
                                        !strcmp(target, "systemui") ? ++systemui :
                                        !strcmp(target, "guide") ? ++guide :
                                        !strcmp(target, "provision") ? ++provision : 0;
                    if (seq <= 256 || !(seq & (seq - 1)) ||
                        (targeted && (targeted <= 8 || !(targeted & (targeted - 1))))) {
                        char line[192];
                        const struct peer_info *peer = &handles[fd].peer;
                        snprintf(line, sizeof line, "FL_APPSPAWN_REQUEST class=%s samples=%u "
                                 "peer=%u source=%s target=%s user=%s instance=%s ms=%ld conn=%llu\n",
                                 kind, seq, peer->ids[0],
                                 !strcmp(peer->domain, "u:r:foundation:s0") ? "foundation" : "other",
                                 target, user, instance, (long)(zx_clock_get_monotonic() / 1000000),
                                 (unsigned long long)stream_koid(handles[fd].connected));
                        zx_debug_write(line, strlen(line));
                    }
                }
            }
            if (waitall && actual)
                actual = stream_waitall(&stream_guard, vec, m.nvec, actual, bytes, capacity,
                                        deadline, flags, framed);
        }
        // A successful synchronous AppSpawn reply can also hold up
        // Foundation work. Include the waiter TID and kernel vs gate time.
        if (trace.side == 1 && actual && trace.waited && trace.wait >= 100000000) {
            static unsigned slow_reads;
            unsigned sample = ++slow_reads;
            if (sample <= 256 || !(sample & (sample - 1))) {
                unsigned reader, uid, gid;
                guest_ids(&reader, &uid, &gid);
                if (fl_appmgr_probe)
                    fl_appmgr_probe(fl_signal_reader(), 0);
                char line[224];
                snprintf(line, sizeof line,
                         "FL_SPAWN_REPLY_WAIT pid=%u tid=%u conn=%llu start_ms=%ld ms=%ld "
                         "kernel_us=%ld reentry_us=%ld bytes=%zu\n",
                         reader, fl_signal_reader(), spawn_connection_id(fd),
                         (long)(trace.start / 1000000), (long)(zx_clock_get_monotonic() / 1000000),
                         (long)(trace.times.kernel / 1000), (long)(trace.times.reentry / 1000), actual);
                zx_debug_write(line, strlen(line));
            }
        }
        if (trace.side == 2 && !actual)
            return spawn_read_result(&trace, fd, nr, "socket", rc, 0);
        return (long)(seq_full_return ? seq_full_return : actual);
    }
    case FL_epoll_ctl: {
        if (file != &epoll_node)
            return file ? -22 : -9;
        return change_interest(fd, x[1], x[2], x[3]);
    }
    default:
        return -38;
    }
}

// Dispatch can release the guest gate while waiting. Take the socket type
// from the original descriptor, then deliver only after all stream guards
// and pending control-message resources have been released. Local sendmmsg
// enters here once per sendmsg, not again for the batch result.
static long event_call(long nr, uint64_t *x, char path[512]) {
    int signal_pipe = 0;
    if (nr == FL_sendto || nr == FL_sendmsg || nr == FL_write || nr == FL_writev ||
        nr == FL_sendmmsg) {
        int fd = x[0];
        const struct file *node = by_fd(fd);
        // A pipe is backed by a Zircon socket, but write(2)/writev(2)
        // on its orphaned writer must signal the calling thread even
        // though the endpoint has no SOCK_STREAM type or message flags.
        if (node == &socket_node && handles[fd].pipe_end) {
            signal_pipe = pipe_write_sigpipe(handles[fd].pipe_end,
                                             nr == FL_write || nr == FL_writev);
        } else if ((node == &socket_node && nr != FL_sendmmsg) ||
            node == &inet_socket_node) {
            unsigned flags = nr == FL_sendmsg ? x[2] :
                             nr == FL_sendto || nr == FL_sendmmsg ? x[3] : 0;
            signal_pipe = socket_send_sigpipe(handles[fd].kind, flags);
        }
    }
    int web_endpoint = 0;
    if (nr == FL_connect && x[2] >= sizeof "/dev/unix/socket/NWebSpawn" + 1 && x[2] <= 110) {
        char prefix[sizeof "/dev/unix/socket/NWebSpawn" + 1];
        web_endpoint = !__arch_copy_from_user(prefix, (void *)x[1], sizeof prefix) &&
                       !memcmp(prefix + 2, "/dev/unix/socket/NWebSpawn", sizeof prefix - 2);
    }
    long rc = event_dispatch(nr, x, path);
    if (web_endpoint || (nr == FL_sendmsg && rc < 0 && !strcmp(guest_domain(),"u:r:foundation:s0"))) {
        static unsigned reports;
        if (reports++ < 64) {
            char line[100];
            snprintf(line, sizeof line, "FL_WEB_ENDPOINT nr=%ld fd=%d rc=%ld\n", nr, (int)x[0], rc);
            zx_debug_write(line, strlen(line));
        }
    }
    if (rc == -EPIPE && signal_pipe) {
        unlock_guest();
        guest_socket_sigpipe();
        lock_guest();
    }
    return rc;
}

int fl_fence_eventfd_create(uint64_t initial, uint64_t *pt_out) {
    if (!pt_out)
        return -EINVAL;
    int i = new_socket(0x80000);
    if (i < 0)
        return i;
    fd_set_file(i, &event_node);
    snprintf(handles[i].buffer_owner, sizeof handles[i].buffer_owner, "%s", guest_domain());
    handles[i].flags |= 2;
    zx_handle_t vmo = 0;
    if (zx_vmo_create(4096, 0, &vmo) || attach_event_state(i, vmo)) {
        if (vmo)
            zx_handle_close(vmo);
        close_fd(i);
        return -12;
    }
    atomic_init(&handles[i].event_state->count, initial);
    atomic_init(&handles[i].event_state->flags, handles[i].flags);
    publish_event_state(i);
    static uint64_t sequence;
    uint64_t pt = ++sequence;
    if (!pt)
        pt = ++sequence;
    *pt_out = pt;
    return i;
}

int fl_fence_acquire_ready(int fd) {
    if (fd < 0 || by_fd(fd) != &event_node)
        return -EBADF;
    struct event_state *st = handles[description(fd)].event_state;
    if (!st)
        return -EBADF;
    return atomic_load(&st->count) ? 1 : 0;
}

#include "../display/present-fence.h"
