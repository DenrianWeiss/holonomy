#include "unix-message.h"
// SPDX-License-Identifier: GPL-2.0-only
struct fl_nl_address {
    uint16_t family, pad;
    uint32_t port, groups;
};
_Static_assert(sizeof(struct fl_nl_address) == 12, "ARM64 sockaddr_nl");

// Before the second init ELF is loaded the immutable ramdisk has no domain.
static int ue_early_init(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid == 1 && !uid && !*guest_domain() && !strcmp(exe_path, "/bin/init_early");
}
static const char *ue_log_tag(void) {
    if (!strcmp(guest_domain(), "u:r:power_host:s0"))
        return "FL_POWER_NETLINK";
    if (fom_monitor())
        return "FL_FOM_NETLINK";
    if (ue_early_init())
        return "FL_EARLY_NETLINK";
    if (!strcmp(guest_domain(), "u:r:usb_host:s0"))
        return "FL_USB_NETLINK";
    return !strcmp(guest_domain(), "u:r:ueventd:s0") ? "FL_UEVENTD_NETLINK" : "FL_KOBJECT_NETLINK";
}

static int ue_event_socket(unsigned long type, unsigned long protocol) {
    if (!*guest_domain() && !ue_early_init())
        return -EACCES;
    if (protocol != 15)
        return -EPROTONOSUPPORT;
    // Linux net/netlink/af_netlink.c accepts SOCK_RAW and SOCK_DGRAM
    // with identical message framing. The guest monitor uses SOCK_RAW.
    unsigned long kind = type & ~(0x80000UL | 0x800UL);
    if (kind != 2 && kind != 3)
        return -ESOCKTNOSUPPORT;
    int fd = new_socket(type);
    if (fd >= 0) {
        struct ue_state state;
        int rc = hub_uevent((struct ue_command){UE_OPEN, 0, 0}, &handles[fd].datagram, &state);
        if (rc) {
            close_fd(fd);
            return rc;
        }
        strcpy(handles[fd].peer.domain, guest_domain());
        handles[fd].netlink = 1;
        handles[fd].flags |= 2;
    }
    return fd;
}

static int ue_address(uintptr_t name, uintptr_t length, unsigned port, unsigned groups) {
    unsigned size;
    if (!name || __arch_copy_from_user(&size, (void *)length, sizeof size))
        return -EFAULT;
    struct fl_nl_address addr = {16, 0, port, groups};
    if (size > sizeof addr)
        size = sizeof addr;
    if (size && copyout(name, &addr, size) < 0)
        return -EFAULT;
    size = sizeof addr;
    return copyout(length, &size, sizeof size) < 0 ? -EFAULT : 0;
}

static int ue_bind(int fd, uint64_t *x) {
    struct fl_nl_address addr;
    if (x[2] < sizeof addr)
        return -EINVAL;
    if (__arch_copy_from_user(&addr, (void *)x[1], sizeof addr))
        return -EFAULT;
    if (addr.family != 16)
        return -EINVAL;
    struct ue_state state;
    int rc = hub_uevent((struct ue_command){UE_BIND, addr.port, addr.groups},
                        &handles[fd].datagram, &state);
    if (!rc)
        handles[fd].nl_port = state.port;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char text[112];
    snprintf(text, sizeof text, "%s bind fd=%d groups=%x rc=%d pid=%u\n", ue_log_tag(),
             fd, addr.groups, rc, pid);
    zx_debug_write(text, strlen(text));
    return rc;
}

static long ue_name(int fd, uint64_t *x) {
    struct ue_state state;
    int rc = hub_uevent((struct ue_command){UE_NAME, 0, 0}, &handles[fd].datagram, &state);
    return rc ? rc : ue_address(x[1], x[2], state.port, state.groups);
}

// Return -ENOSYS only after permission checks for a generic SOL_SOCKET operation.
static long ue_sockopt(int fd, int set, uint64_t *x) {
    unsigned level = x[1], opt = x[2], val = 0, len = x[4];
    if (level != 1 && level != 270)
        return -ENOPROTOOPT;
    struct ue_state s;
    unsigned key = level == 1 ? 0x10000u | opt : opt;
    if (opt > 65535)
        return -ENOPROTOOPT;
    if (set) {
        if (level == 1 && opt != 8 && opt != 16 && opt != 32 && opt != 33) {
            if (ue_early_init() || security_uevent_socket(guest_domain(), handles[fd].peer.domain, "setopt"))
                return -ENOSYS;
            return -EACCES;
        }
        if (level == 1 && (int)len < 4)
            return -EINVAL;
        if (len >= 4 && __arch_copy_from_user(&val, (void *)x[3], 4))
            return -EFAULT;
        if (level == 270 && opt == 8 && !guest_net_capable(11))
            return -EPERM;
        if (level == 1 && (opt == 32 || opt == 33)) {
            if (!guest_net_capable(12))
                return -EPERM;
            unsigned min = opt == 32 ? 4608 : 2304;
            val = (int)val < 0 ? 0 : val > INT32_MAX/2 ? INT32_MAX/2 : val;
            val = val * 2 < min ? min : val * 2;
            if (opt == 32) {
                if (!ue_early_init() && !security_uevent_socket(guest_domain(), handles[fd].peer.domain, "setopt"))
                    return -EACCES;
                handles[fd].sndbuf = val;
                return 0;
            }
            key = 0x10008;
        } else if (level == 1 && opt == 8)
            val = socket_buffer_size(val, 0);
        int rc = hub_uevent((struct ue_command){UE_SET, key, val}, &handles[fd].datagram, &s);
        if (!rc) {
            handles[fd].rcvbuf = s.rcvbuf;
            handles[fd].passcred = s.passcred;
        }
        return rc;
    }
    int rc = hub_uevent((struct ue_command){UE_GET, key, 0}, &handles[fd].datagram, &s);
    if (rc)
        return rc;
    if (level == 1 && opt != 4 && opt != 8 && opt != 16)
        return -ENOSYS;
    if (__arch_copy_from_user(&len, (void *)x[4], 4))
        return -EFAULT;
    if ((int)len < 0)
        return -EINVAL;
    unsigned bytes = len < 4 ? len : 4;
    if (level == 1) {
        val = opt == 4 ? s.error : opt == 8 ? s.rcvbuf : s.passcred;
        len = bytes;
    } else if (opt == 9) {
        val = s.groups;
        len = s.allocated ? 4 : 0;
        bytes = bytes == 4 ? len : 0;
    } else {
        if (opt != 3 && opt != 4 && opt != 5 && opt != 10 && opt != 11 && opt != 12)
            return -ENOPROTOOPT;
        if (len < 4)
            return -EINVAL;
        val = !!(s.options & (1u << opt));
        len = 4;
    }
    return (bytes && copyout(x[3], &val, bytes) < 0) || copyout(x[4], &len, 4) < 0 ? -EFAULT : 0;
}

// Linux arm64 put_cmsg: lengths exclude alignment padding. Only the native
// receiver (kernel port zero, group one) and supervisor devices can enqueue.
static int ue_cmsg(struct message *m, size_t room, int level, int type, unsigned bytes) {
    struct { uint64_t len; int level, type; unsigned payload[4]; } c =
        {16 + bytes, level, type, {level == 270, 0, 0, 0}};
    size_t left = room - m->controllen;
    if (!m->control || left < 16) {
        m->flags |= 8;
        return 0;
    }
    if (left < c.len) {
        c.len = left;
        m->flags |= 8;
    }
    size_t size = (c.len + 7) & ~7UL;
    if (size > left)
        size = left;
    if (m->control + m->controllen < m->control ||
        copyout(m->control + m->controllen, &c, size) < 0)
        return -EFAULT;
    m->controllen += size;
    return 0;
}

static long ue_packet(int fd, long nr, uint64_t *x) {
    int msg = nr == FL_recvmsg;
    struct message m = {0};
    struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
    unsigned flags = nr == FL_read || nr == FL_readv ? 0 : msg ? x[2] : x[3];
    if (flags & 1) // MSG_OOB
        return -EOPNOTSUPP;
    if (msg || nr == FL_readv) {
        if (msg && __arch_copy_from_user(&m, (void *)x[1], sizeof m))
            return -EFAULT;
        if (!msg) {
            m.vec = x[1];
            m.nvec = x[2];
        }
        if (msg && m.nvec > 1024)
            return -EMSGSIZE;
        int rc = import_io_vectors(&list, m.vec, m.nvec);
        if (rc || (!msg && !list.bytes))
            return rc;
    } else {
        if (nr == FL_read && !x[2])
            return 0;
        list.v = list.small;
        list.v[0] = (struct vector){x[1], x[2]};
        m.nvec = 1;
    }
    zx_handle_t h = handles[fd].datagram;
    if (!h)
        return -ENOTCONN;
    struct ue_state state;
    int auth = hub_uevent((struct ue_command){UE_RECV, 0, 0}, &handles[fd].datagram, &state);
    if (auth || state.error)
        return auth ? auth : -(long)state.error;
    unsigned char data[4096];
    size_t received = 0;
    int nonblocking = (flags & 64) || (file_status(fd) & 0x800);
    int64_t timeout = handles[description(fd)].timeout[0];
    zx_time_t deadline = timeout && !nonblocking ? zx_deadline_after(timeout) : ZX_TIME_INFINITE;
    for (;;) {
        int rc = zx_socket_read(h, flags & 2 ? ZX_SOCKET_PEEK : 0, data, sizeof data, &received);
        if (!rc)
            break;
        if (rc != ZX_ERR_SHOULD_WAIT)
            return -EIO;
        if (nonblocking)
            return -EAGAIN;
        rc = datagram_wait(h, ZX_SOCKET_READABLE, deadline, 0);
        if (handles[fd].datagram != h || rc == ZX_ERR_CANCELED)
            return -EBADF;
        if (rc == FL_DGRAM_INTERRUPTED)
            return -EINTR;
        if (rc == ZX_ERR_NO_MEMORY)
            return -ENOMEM;
        if (rc)
            return rc == ZX_ERR_TIMED_OUT ? -EAGAIN : -EIO;
    }
    long copied = scatter_io(list.v, m.nvec, data, received);
    size_t capacity = msg || nr == FL_readv ? list.bytes : x[2];
    if (copied < 0 || (size_t)copied < (capacity < received ? capacity : received))
        return -EFAULT;
    size_t total = copied;
    unsigned result = flags & 32 ? received : total;
    if (nr == FL_recvfrom && x[4] && ue_address(x[4], x[5], 0, 1))
        return -EFAULT;
    if (msg) {
        struct fl_nl_address sender = {16, 0, 0, 1};
        unsigned size = (unsigned)m.namelen;
        if (size > sizeof sender)
            size = sizeof sender;
        if (m.name && size && copyout(m.name, &sender, size) < 0)
            return -EFAULT;
        m.namelen = m.name ? sizeof sender : 0;
        m.flags = unix_recv_flags(flags, total < received);
        size_t room = m.controllen;
        m.controllen = 0;
        if ((state.options & (1u << 3)) && ue_cmsg(&m, room, 270, 3, 4))
            return -EFAULT;
        if (state.passcred && ue_cmsg(&m, room, 1, 2, 12))
            return -EFAULT;
        if (copyout(x[1], &m, sizeof m) < 0)
            return -EFAULT;
    }
    return result;
}

static long ue_receive(int fd, long nr, uint64_t *x) {
    if (nr != FL_recvmmsg)
        return ue_packet(fd, nr, x);
    int64_t ts[2];
    zx_time_t until = ZX_TIME_INFINITE;
    if (x[4]) {
        if (__arch_copy_from_user(ts, (void *)x[4], sizeof ts))
            return -EFAULT;
        if (ts[0] < 0 || (uint64_t)ts[1] >= 1000000000)
            return -EINVAL;
        if (ts[0] <= (INT64_MAX - ts[1]) / 1000000000)
            until = zx_deadline_after(ts[0] * 1000000000 + ts[1]);
    }
    struct batch_msg { struct message msg; unsigned bytes, pad; };
    unsigned count = 0, flags = (unsigned)x[3];
    zx_handle_t socket = handles[fd].datagram;
    while (count < (unsigned)x[2]) {
        if (count && until != ZX_TIME_INFINITE && zx_clock_get_monotonic() >= until)
            break;
        uintptr_t pos = x[1] + (size_t)count * sizeof(struct batch_msg);
        if (pos < x[1] || pos > UINTPTR_MAX - sizeof(struct batch_msg))
            return count ? (long)count : -EFAULT;
        if (handles[fd].datagram != socket)
            break;
        unsigned subflags = flags & ~0x10000u;
        if (count && (flags & 0x10000u))
            subflags |= 64u; // MSG_DONTWAIT after first datagram
        long rc = ue_packet(fd, FL_recvmsg, (uint64_t[6]){fd, pos, subflags});
        if (rc < 0) {
            if (count)
                break;
            return rc;
        }
        uint32_t bytes = (uint32_t)rc;
        if (copyout(pos + sizeof(struct message), &bytes, sizeof bytes) < 0) {
            if (count)
                break;
            return -EFAULT;
        }
        ++count;
    }
    if (count && x[4]) {
        int64_t left = until - zx_clock_get_monotonic();
        if (left < 0)
            left = 0;
        ts[0] = left / 1000000000;
        ts[1] = left % 1000000000;
        if (copyout(x[4], ts, sizeof ts) < 0)
            return -EFAULT;
    }
    return count;
}
