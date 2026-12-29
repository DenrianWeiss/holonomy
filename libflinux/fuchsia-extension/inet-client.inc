#include "unix-message.h"
// IP, packet and netlink sockets retain their creation namespace at the supervisor.
// Keep guest addresses on this side of the channel.
static int64_t inet_timeout_load(unsigned lead, unsigned which) {
    struct event_state *state = handles[lead].event_state;
    return state ? atomic_load(&state->inet_timeout[which]) : handles[lead].timeout[which];
}
static void inet_timeout_store(unsigned lead, unsigned which, int64_t ns) {
    handles[lead].timeout[which] = ns;
    struct event_state *state = handles[lead].event_state;
    if (state)
        atomic_store(&state->inet_timeout[which], ns);
}
static void setsockopt_fail_log(int fd, const uint64_t *x, long rc) {
    static struct { uint64_t key; unsigned n; } samples[32];
    static unsigned slots;
    uint64_t key = ((uint64_t)(uint32_t)x[1] << 40) ^ ((uint64_t)(uint32_t)x[2] << 12) ^ (uint64_t)(-rc);
    unsigned i = 0;
    while (i < slots && samples[i].key != key)
        ++i;
    unsigned n;
    if (i == slots) {
        if (slots >= 32)
            return;
        samples[slots].key = key;
        samples[slots].n = 1;
        ++slots;
        n = 1;
    } else {
        n = ++samples[i].n;
        if (n > 4)
            return;
    }
    int fam = -1, type = -1;
    if (fd >= 0 && fd < MAXFD) {
        const struct file *f = by_fd(fd);
        if (f == &socket_node) {
            fam = handles[fd].netlink ? 16 : 1;
            type = (int)handles[fd].kind;
        } else if (f == &inet_socket_node) {
            fam = inet_fd_fam[fd] ? (int)inet_fd_fam[fd] : -1;
            type = (int)handles[fd].kind;
        }
    }
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[192];
    int ln = snprintf(line, sizeof line,
                      "FL_SETSOCKOPT_FAIL pid=%u fd=%d fam=%d type=%d level=%lu opt=%lu optlen=%lu rc=%ld\n",
                      pid, fd, fam, type, (unsigned long)x[1], (unsigned long)x[2],
                      (unsigned long)x[4], rc);
    if (ln > 0)
        zx_debug_write(line, (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
}

static int inet_install(zx_handle_t ch, zx_handle_t ev, unsigned type) {
    int fd = fd_find(3, 0);
    if (fd >= (int)guest_nofile_limit()) {
        zx_handle_close(ch);
        zx_handle_close(ev);
        return -24;
    }
    const char *domain = guest_domain();
    if (!domain || !*domain || strlen(domain) >= sizeof handles[fd].buffer_owner) {
        zx_handle_close(ch);
        zx_handle_close(ev);
        return -EACCES;
    }
    strcpy(handles[fd].buffer_owner, domain);
    fd_set_file(fd, &inet_socket_node);
    handles[fd].inet_ch = ch;
    handles[fd].event = ev;
    handles[fd].flags = 2 | (type & INET_O_NONBLOCK);
    handles[fd].cloexec = !!(type & INET_O_CLOEXEC);
    handles[fd].kind = type & 15;
    return fd;
}

static int inet_open_guest(uint64_t *x) {
    unsigned type = x[1];
    if (type & ~(15 | INET_O_CLOEXEC | INET_O_NONBLOCK)) return -22;
    unsigned kind = type & 15;
    unsigned cuid, cgid;
    uint64_t caps = guest_access_ids(1, &cuid, &cgid);
    int rc = inet_open_check(x[0], kind, caps);
    if (rc) return rc;
    zx_handle_t ch, server, ev = 0;
    if (zx_channel_create(0, &ch, &server)) return -12;
    unsigned netns = fl_netns_id();
    unlock_guest();
    rc = hub_inet_open_with_caps(x[0], kind, x[2], caps, netns, server, &ev);
    if (!rc) {
        struct inet_open_hs hs;
        uint32_t n = 0;
        int z = zx_object_wait_one(ch, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                                   zx_deadline_after(INET_RPC_QUICK_TIMEOUT_NS), NULL);
        if (!z) z = zx_channel_read(ch, 0, &hs, NULL, sizeof hs, 0, &n, NULL);
        rc = z ? inet_errno_from_zx(z, -5) :
             n == sizeof hs && hs.magic == INET_HS_MAGIC ? hs.result : -5;
    }
    lock_guest();
    if (!rc) {
        rc = inet_install(ch, ev, type);
        ch = ev = 0; // inet_install also closes both handles on EMFILE
    }
    if (rc >= 0 && rc < MAXFD) inet_fd_fam[rc] = (unsigned char)x[0];
    if (rc < 0) {
        if (ch) zx_handle_close(ch);
        if (ev) zx_handle_close(ev);
    }
    static unsigned opens;
    unsigned count = ++opens;
    if (count <= 8 || !(count & (count - 1))) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        char line[112];
        snprintf(line, sizeof line, "FL_INET_OPEN pid=%u family=%u type=%u proto=%u fd=%d n=%u\n",
                 pid, (unsigned)x[0], type, (unsigned)x[2], rc, count);
        zx_debug_write(line, strlen(line));
    }
    if (x[0] == INET_AF_NETLINK) {
        static unsigned nl_opens;
        if (nl_opens < 8) {
            ++nl_opens;
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[112];
            int ln = snprintf(line, sizeof line, "FL_NETLINK_PROTO pid=%u proto=%u type=%u fd=%d\n",
                              pid, (unsigned)x[2], (unsigned)x[1], rc);
            if (ln > 0)
                zx_debug_write(line, (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
        }
    }
    return rc;
}

static int inet_copy_in(void *dst, uintptr_t src, size_t len) {
    return len && (!src || __arch_copy_from_user(dst, (void *)src, len)) ? -14 : 0;
}

// A non-inet socket can borrow an inet control channel for SIOCGIFCONF.
// The nested ifconf buffer follows the normal inline/VMO path.
static long inet_transfer(int fd, long nr, uint64_t *x, uint64_t limit, zx_handle_t control_ch) {
    if (control_ch && (nr != FL_ioctl || x[1] != INET_SIOCGIFCONF))
        return -INET_EINVAL;
    struct inet_req req = {.magic = INET_MAGIC, .nonblock = !control_ch && !!(file_status(fd) & INET_O_NONBLOCK)};
    unsigned cuid = 0, cgid = 0;
    req.eff_caps = guest_access_ids(1, &cuid, &cgid);
    struct message m = {0};
    struct vector single = {x[1], x[2]};
    struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
    struct vector *vec = &single;
    size_t count = 1, len = 0;
    uintptr_t addr = 0, addrlen = 0;
    unsigned cap = 0, kind = control_ch ? 2 : handles[fd].kind;
    int msg = nr == FL_sendmsg || nr == FL_recvmsg;
    int input = 0, output = 0, timeout_index = -1;
    switch (nr) {
    case FL_lseek: return -29;
    case FL_bind: case FL_connect:
        req.op = nr == FL_bind ? INET_OP_BIND : INET_OP_CONNECT;
        addr = x[1];
        req.addr_len = x[2];
        break;
    case FL_listen: case FL_shutdown:
        req.op = nr == FL_listen ? INET_OP_LISTEN : INET_OP_SHUTDOWN;
        req.cmd = x[1];
        break;
    case FL_accept: case FL_accept4: case FL_getsockname: case FL_getpeername:
        req.op = nr == FL_getsockname ? INET_OP_GETSOCKNAME :
                 nr == FL_getpeername ? INET_OP_GETPEERNAME : INET_OP_ACCEPT;
        if (nr == FL_accept4 && (x[3] & ~(INET_O_NONBLOCK | INET_O_CLOEXEC))) return -22;
        if (!x[1] && req.op != INET_OP_ACCEPT) return -14;
        addr = x[1];
        addrlen = x[2];
        break;
    case FL_setsockopt: case FL_getsockopt:
        input = nr == FL_setsockopt;
        output = !input;
        req.op = input ? INET_OP_SETSOCKOPT : INET_OP_GETSOCKOPT;
        req.level = x[1];
        req.optname = x[2];
        if (input) {
            cap = x[4];
            if (req.level == 1) timeout_index = socket_timeout_index(req.optname);
        } else if (inet_copy_in(&cap, x[4], sizeof cap)) return -14;
        if ((int)cap < 0) return -22;
        single = (struct vector){x[3], cap};
        len = cap;
        if (input && inet_filter_option(req.level, req.optname)) {
            struct inet_fprog program;
            if (cap != sizeof program) return -INET_EINVAL;
            if (inet_copy_in(&program, x[3], sizeof program)) return -INET_EFAULT;
            if (!program.count || program.count > INET_FILTER_MAX) return -INET_EINVAL;
            len = program.count * INET_FILTER_INSN_SIZE;
            single = (struct vector){program.insns, len};
        } else if (output && req.level == INET_SOL_SOCKET && req.optname == INET_SO_ATTACH_FILTER) {
            // SO_GET_FILTER uses instruction counts, unlike byte-valued options.
            len = (cap > INET_FILTER_MAX ? INET_FILTER_MAX : cap) * INET_FILTER_INSN_SIZE;
            single.len = len;
        }
        break;
    case FL_ioctl:
        req.op = INET_OP_IOCTL;
        req.cmd = x[1];
        switch (req.cmd) {
        case 0x5421:
            if (inet_copy_in(&cap, x[2], 4)) return -14;
            return change_fd_flags(fd, INET_O_NONBLOCK, cap ? INET_O_NONBLOCK : 0);
        case 0x541b: case 0x5411: case 0x8905: len = 4; break;
        case INET_SIOCGIFCONF: {
            struct inet_ifconf conf;
            if (inet_copy_in(&conf, x[2], sizeof conf)) return -INET_EFAULT;
            if (conf.buffer && conf.len < 0) return -INET_EINVAL;
            req.aux = !!conf.buffer;
            len = conf.buffer ? (unsigned)conf.len : 0;
            single = (struct vector){conf.buffer, len};
            output = 1;
            break;
        }
        case 0x8953: case 0x8954: case 0x8955: // SIOCDARP, SIOCGARP, SIOCSARP
            input = 1;
            len = INET_ARPREQ_BYTES;
            break;
        case 0x8916: case 0x8936: // SIOCSIFADDR and SIOCDIFADDR
            input = 1;
            len = inet_fd_fam[description(fd)] == INET_AF_INET6 ?
                  INET_IN6_IFREQ_BYTES : INET_IFREQ_BYTES;
            break;
        case 0x8910: case 0x8913: case 0x8914: case 0x8915: case 0x8917: case 0x8918:
        case 0x8919: case 0x891a: case 0x891b: case 0x891c: case 0x891d: case 0x891e:
        case 0x8921: case 0x8922: case 0x8923: case 0x8924: case 0x8927: case 0x8933:
        case 0x8942: case 0x8943:
            input = 1;
            len = INET_IFREQ_BYTES;
            break;
        default: return -25;
        }
        if (req.cmd != INET_SIOCGIFCONF)
            single = (struct vector){x[2], len};
        output = 1;
        break;
    case FL_read: case FL_write: case FL_readv: case FL_writev:
    case FL_sendto: case FL_recvfrom: case FL_recvmsg: case FL_sendmsg:
        input = nr == FL_write || nr == FL_writev || nr == FL_sendto || nr == FL_sendmsg;
        output = !input;
        req.op = input ? INET_OP_SEND : INET_OP_RECV;
        if (msg) {
            if (inet_copy_in(&m, x[1], sizeof m)) return -14;
            req.flags = x[2];
            addr = m.name;
            if (addr) {
                if (input) req.addr_len = (unsigned)m.namelen;
                else cap = (unsigned)m.namelen;
            }
            if (input && m.controllen > INET_CTRL_MAX) return -90;
            req.ctrl_len = m.controllen > INET_CTRL_MAX ? INET_CTRL_MAX : m.controllen;
        } else if (nr == FL_sendto || nr == FL_recvfrom) {
            req.flags = x[3];
            addr = x[4];
            if (input && addr) req.addr_len = x[5];
            if (output) addrlen = x[5];
        }
        if (msg || nr == FL_readv || nr == FL_writev) {
            count = msg ? m.nvec : x[2];
            int err = import_io_vectors(&list, msg ? m.vec : x[1], count);
            if (err) return err;
            vec = list.v;
            len = list.bytes;
        } else len = single.len;
        if (output && len > INET_KREAD_MAX) len = INET_KREAD_MAX;
        if (kind == 2 && input && len > 65535) return -90;
        break;
    default: return -38;
    }
    if (len > INET_MAX_DATA || req.addr_len > INET_ADDR_MAX) return -22;
    if (inet_copy_in(req.addr, addr, req.addr_len)) return -14;
    if (addr && !msg && (output || req.op == INET_OP_ACCEPT || req.op == INET_OP_GETSOCKNAME ||
                         req.op == INET_OP_GETPEERNAME) &&
        inet_copy_in(&cap, addrlen, 4)) return -14;
    if (addr && (int)cap < 0) return -22;
    req.data_len = len;
    if (req.op == INET_OP_RECV) {
        unsigned pid = 0, uid = 0, gid = 0;
        guest_ids(&pid, &uid, &gid);
        req.aux = pid;
    }
    req.use_vmo = len > INET_INLINE_MAX;
    req.timeout_ns = control_ch ? INET_RPC_QUICK_TIMEOUT_NS : inet_timeout_load(description(fd), req.op == INET_OP_SEND || req.op == INET_OP_CONNECT);
    if (limit && (!req.timeout_ns || limit < req.timeout_ns)) req.timeout_ns = limit;
    size_t control = req.op == INET_OP_SEND ? req.ctrl_len : 0;
    size_t qlen = sizeof req + inet_req_inline_bytes(&req);
    size_t rlen = sizeof(struct inet_rep) + (output && !req.use_vmo ? len : 0) +
                  (req.op == INET_OP_RECV ? req.ctrl_len : 0);
    // The channel write copies the request before reading the reply.
    size_t need = qlen > rlen ? qlen : rlen;
    _Alignas(8) unsigned char small[512];
    unsigned char *buf = need <= sizeof small ? small : malloc(need);
    if (!buf) return -12;
    struct inet_rep *rep = (void *)buf;
    zx_handle_t vmo = 0, transfer = 0, hs[2] = {0};
    uint32_t n = 0, bytes = 0;
    long rc = -14;
    uintptr_t mapping = 0;
    size_t span = (len + 4095) & ~(size_t)4095;
    memcpy(buf, &req, sizeof req);
    if (inet_copy_in(buf + sizeof req, m.control, control)) goto done;
    if (req.use_vmo) {
        rc = -12;
        if (zx_vmo_create(span, 0, &vmo) ||
            zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                        0, vmo, 0, span, &mapping)) goto done;
    }
    unsigned char *data = mapping ? (void *)mapping : buf + sizeof req + control;
    if (input) {
        size_t pos = 0;
        rc = -14;
        for (size_t i = 0; i < count && pos < len; ++i) {
            size_t take = vec[i].len < len - pos ? vec[i].len : len - pos;
            if (req.op == INET_OP_SEND ?
                socket_payload_in(fd, nr, x, "inet", i, data + pos, vec[i].ptr, take) :
                inet_copy_in(data + pos, vec[i].ptr, take)) goto done;
            pos += take;
        }
    } else if (req.op == INET_OP_IOCTL && req.cmd != INET_SIOCGIFCONF) memset(data, 0, len);
    int64_t tv[2] = {0};
    if (timeout_index >= 0 && len >= sizeof tv) memcpy(tv, data, sizeof tv);
    zx_handle_t ch = control_ch ? control_ch : handles[fd].inet_ch;
    zx_channel_call_args_t a = {.wr_bytes = buf, .wr_num_bytes = qlen,
        .rd_bytes = buf, .rd_num_bytes = rlen, .rd_handles = hs, .rd_num_handles = 2};
    if (vmo) {
        rc = -12;
        if (zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &transfer)) goto done;
        a.wr_handles = &transfer;
        a.wr_num_handles = 1;
    }
    unlock_guest();
    int z = zx_channel_call(ch, 0, ZX_TIME_INFINITE, &a, &bytes, &n);
    lock_guest();
    rc = z ? inet_errno_from_zx(z, -5) : -5;
    if (z || !inet_rep_valid(rep, bytes, req.use_vmo) || rep->data_len > len ||
        rep->ctrl_len > req.ctrl_len || n != (req.op == INET_OP_ACCEPT && !rep->result ? 2u : 0u))
        goto done;
    rc = rep->result;
    if (rc == -EFAULT && req.op == INET_OP_SEND) {
        static unsigned faults;
        unsigned sample = ++faults;
        if (sample <= 16 || !(sample & (sample - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[160];
            snprintf(line, sizeof line,
                     "FL_SOCKET_FAULT pid=%u tid=%u nr=%ld fd=%d route=inet_reply kind=%u len=%zu vmo=%u n=%u\n",
                     pid, fl_signal_reader(), nr, fd, kind, len, (unsigned)req.use_vmo, sample);
            zx_debug_write(line, strlen(line));
        }
    }
    if (rc < 0) goto done;
    if (timeout_index >= 0 && handles[fd].inet_ch == ch) {
        int64_t ns = tv[0] < 0 ? 1 : tv[0] > INT64_MAX / 1000000000 - 1 ?
                     INT64_MAX : tv[0] * 1000000000 + tv[1] * 1000;
        inet_timeout_store(description(fd), timeout_index, ns);
    }
    if (output && rep->data_len) {
        long copied = scatter_io(vec, count, mapping ? (void *)mapping : (void *)(rep + 1), rep->data_len);
        if (copied != rep->data_len) { rc = copied; goto done; }
    }
    if (addr && (output || req.op == INET_OP_ACCEPT || req.op == INET_OP_GETSOCKNAME ||
                 req.op == INET_OP_GETPEERNAME)) {
        unsigned take = cap < rep->addr_len ? cap : rep->addr_len;
        if ((take && copyout(addr, rep->addr, take) < 0) ||
            (!msg && copyout(addrlen, &rep->addr_len, 4) < 0)) { rc = -14; goto done; }
    }
    if (nr == FL_recvmsg) {
        unsigned char *ctrl = (unsigned char *)(rep + 1) + (mapping ? 0 : rep->data_len);
        m.controllen = rep->ctrl_len;
        unsigned flags = (rep->msg_flags & ~INET_MSG_DONTWAIT) | (req.flags & FL_UNIX_CLOEXEC);
        if ((rep->ctrl_len && copyout(m.control, ctrl, rep->ctrl_len) < 0) ||
            copyout(x[1] + 8, &rep->addr_len, 4) < 0 ||
            copyout(x[1] + 40, &m.controllen, 8) < 0 || copyout(x[1] + 48, &flags, 4) < 0) rc = -14;
    }
    if (req.op == INET_OP_IOCTL && req.cmd == INET_SIOCGIFCONF &&
        copyout(x[2], &rep->out_len, sizeof rep->out_len) < 0) rc = -INET_EFAULT;
    if (nr == FL_getsockopt && copyout(x[4], &rep->out_len, 4) < 0) rc = -14;
    if (req.op == INET_OP_ACCEPT) {
        rc = inet_install(hs[0], hs[1], kind | (nr == FL_accept4 ? x[3] : 0));
        if (rc >= 0 && rc < MAXFD) inet_fd_fam[rc] = inet_fd_fam[fd];
        n = 0;
    }
done:
    if (n) zx_handle_close_many(hs, n);
    if (mapping) zx_vmar_unmap(zx_vmar_root_self(), mapping, span);
    if (vmo) zx_handle_close(vmo);
    if (buf != small) free(buf);
    return rc;
}

static long inet_one(int fd, long nr, uint64_t *x, uint64_t limit) {
    return inet_transfer(fd, nr, x, limit, 0);
}

static long inet_guest_call(int fd, long nr, uint64_t *x) {
    if (nr != FL_recvmmsg && nr != FL_sendmmsg) {
        long rc = inet_one(fd, nr, x, 0);
        if (nr == FL_setsockopt && rc) setsockopt_fail_log(fd, x, rc);
        if (nr == FL_sendto && rc == -EAGAIN) {
            static unsigned send_eagain;
            unsigned n = ++send_eagain;
            if (n <= 16 || !(n & (n - 1))) {
                unsigned pid = 0, uid = 0, gid = 0;
                guest_ids(&pid, &uid, &gid);
                char line[160];
                int ln = snprintf(line, sizeof line,
                                  "FL_INET_SEND_EAGAIN pid=%u fd=%d fam=%u kind=%u open=%x flags=%x to=%llu n=%u\n",
                                  pid, fd, inet_fd_fam[fd], handles[fd].kind, file_status(fd),
                                  (unsigned)(nr == FL_sendto ? x[3] : 0),
                                  (unsigned long long)inet_timeout_load(description(fd), 1), n);
                zx_debug_write(line, ln > 0 && (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
            }
        }
        return rc;
    }
    int receive = nr == FL_recvmmsg;
    unsigned count = (unsigned)x[2];
    if (!receive && count > 1024)
        count = 1024; // Linux UIO_MAXIOV clamp applies to sendmmsg only.
    if (!count)
        return 0;
    unsigned flags = (unsigned)x[3];
    zx_handle_t original = handles[fd].inet_ch;
    int timed = receive && x[4] != 0;
    int64_t until = INT64_MAX;
    if (timed) {
        struct fl_timespec t;
        if (inet_copy_in(&t, x[4], sizeof t)) return -14;
        if (t.sec < 0 || t.nsec < 0 || t.nsec >= 1000000000) return -22;
        int64_t ns = t.sec <= (INT64_MAX - t.nsec) / 1000000000 ?
                     t.sec * 1000000000LL + t.nsec : INT64_MAX;
        until = ns >= INT64_MAX - zx_clock_get_monotonic() ?
                INT64_MAX : zx_deadline_after(ns);
    }
    unsigned i = 0;
    for (; i < count; ++i) {
        if (i && timed && zx_clock_get_monotonic() >= until)
            break;
        unsigned subflags = receive ? flags & ~0x10000u : flags;
        if (receive && i && (flags & 0x10000u))
            subflags |= INET_MSG_DONTWAIT;
        uint64_t pos = x[1] + (uint64_t)i * 64;
        if (pos < x[1] || pos > UINTPTR_MAX - 64)
            return i ? (long)i : -14L;
        // Per-packet waits use SO_RCVTIMEO/SO_SNDTIMEO (or MSG_DONTWAIT), never
        // the batch timeout as a socket deadline.
        long rc = inet_one(fd, receive ? FL_recvmsg : FL_sendmsg,
                           (uint64_t[6]){fd, pos, subflags}, 0);
        if (rc >= 0) {
            uint32_t mlen = (uint32_t)rc;
            if (copyout(pos + 56, &mlen, sizeof mlen) < 0)
                rc = -14;
        }
        if (rc < 0)
            return i ? (long)i : rc;
        if (handles[fd].inet_ch != original) {
            ++i;
            break;
        }
    }
    if (i && timed) {
        int64_t left = until - zx_clock_get_monotonic();
        struct fl_timespec rem = {0};
        if (left > 0 && until != INT64_MAX)
            rem = (struct fl_timespec){left / 1000000000LL, left % 1000000000LL};
        if (copyout(x[4], &rem, sizeof rem) < 0)
            return -14;
    }
    return i;
}
