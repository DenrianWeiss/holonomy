// SPDX-License-Identifier: GPL-2.0-only
// Linux net/socket.c do_recvmmsg / __sys_sendmmsg. The batch timeout bounds
// remaining datagrams only after a datagram has arrived; it is never passed as
// the socket wait deadline. Each receive uses SO_RCVTIMEO (or nonblocking mode
// from MSG_DONTWAIT / O_NONBLOCK). MSG_WAITFORONE sets MSG_DONTWAIT after the
// first packet. Errors are returned only when zero entries were received; once
// >=1 entries succeeded, msg_len writeback failure or a later error returns n.
static void recvmmsg_err_log(int fd, unsigned count, unsigned flags, int timed, int64_t budget_ns,
                             int64_t rcvtimeo_ns, long rc) {
    static unsigned samples;
    if (samples >= 32)
        return;
    ++samples;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    int nb = !!(flags & 0x40) || !!(file_status(fd) & 0x800);
    long long timeout_ms = timed ? (long long)(budget_ns / 1000000) : -1;
    long long rcv_ms = (long long)(rcvtimeo_ns / 1000000);
    const char *src = rc == -EINTR ? "eintr" : rc == -EFAULT ? "fault" :
                      rc == -EAGAIN ? (nb ? "nonblock" : rcvtimeo_ns > 0 ? "rcvtimeo" : "eagain") :
                      "errno";
    char line[256];
    int ln = snprintf(line, sizeof line,
                      "FL_RECVMMSG_ERR pid=%u tid=%u fd=%d flags=0x%x nb=%d n=%u timeout_ms=%lld "
                      "rcvtimeo_ms=%lld got=%d src=%s rc=%ld\n",
                      pid, fl_signal_reader(), fd, flags, nb, count, timeout_ms, rcv_ms, 0, src, rc);
    if (ln > 0)
        zx_debug_write(line, (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
}

// Local streams and datagrams use the same Linux mmsghdr layout.
// Reenter the single-message path only with recvmsg or sendmsg.
static long unix_batch_io(int fd, long nr, uint64_t *x,
                          long (*single)(long, uint64_t *, char *), char *path) {
    unsigned endpoint = single ? handles[fd].connected : 0;
    int receive = nr == FL_recvmmsg;
    unsigned count = (unsigned)x[2], flags = (unsigned)x[3];
    if (!receive && count > 1024)
        count = 1024; // Linux UIO_MAXIOV clamp applies to sendmmsg, not recvmmsg.
    uint64_t base = x[1];
    if (count && base > UINTPTR_MAX - (uint64_t)count * 64)
        return -EFAULT;
    if (!count)
        return 0;

    zx_time_t end = ZX_TIME_INFINITE;
    int timed = receive && x[4] != 0;
    int64_t budget_ns = 0;
    if (timed) {
        struct fl_timespec t;
        if (__arch_copy_from_user(&t, (void *)x[4], sizeof t))
            return -EFAULT;
        if (t.sec < 0 || t.nsec < 0 || t.nsec >= 1000000000)
            return -EINVAL;
        if (t.sec <= (INT64_MAX - t.nsec) / 1000000000)
            budget_ns = t.sec * 1000000000LL + t.nsec;
        else
            budget_ns = INT64_MAX;
        end = budget_ns >= ZX_TIME_INFINITE - zx_clock_get_monotonic() ?
              ZX_TIME_INFINITE : zx_deadline_after(budget_ns);
    }
    int64_t rcvtimeo_ns = handles[description(fd)].timeout[0];

    unsigned n = 0;
    while (n < count) {
        // First datagram always attempts its normal socket receive even when
        // timeout is zero; batch expiry is only checked between datagrams.
        if (n && timed && zx_clock_get_monotonic() >= end)
            break;
        unsigned subflags = receive ? flags & ~0x10000u : flags;
        if (receive && n && (flags & 0x10000u))
            subflags |= 0x40u; // MSG_DONTWAIT
        uint64_t pos = base + (uint64_t)n * 64;
        if (single && handles[fd].connected != endpoint)
            break; // another thread closed and reused the FD while waiting
        uint64_t args[6] = {fd, pos, subflags};
        long op = receive ? FL_recvmsg : FL_sendmsg;
        long rc = single ? single(op, args, path) : datagram_one(fd, op, args);
        if (rc >= 0) {
            uint32_t mlen = (uint32_t)rc;
            if (copyout(pos + 56, &mlen, sizeof mlen) < 0)
                rc = -EFAULT;
        }
        if (rc < 0) {
            if (n)
                break;
            if (receive)
                recvmmsg_err_log(fd, count, flags, timed, budget_ns, rcvtimeo_ns, rc);
            return rc;
        }
        ++n;
    }
    if (n && timed) {
        int64_t left = end - zx_clock_get_monotonic();
        struct fl_timespec t = {0};
        if (left > 0 && left != INT64_MAX)
            t = (struct fl_timespec){left / 1000000000, left % 1000000000};
        if (copyout(x[4], &t, sizeof t) < 0)
            return -EFAULT;
    }
    return n;
}

static long datagram_io(int fd, long nr, uint64_t *x) {
    if (nr != FL_recvmmsg && nr != FL_sendmmsg)
        return datagram_one(fd, nr, x);
    return unix_batch_io(fd, nr, x, NULL, NULL);
}
