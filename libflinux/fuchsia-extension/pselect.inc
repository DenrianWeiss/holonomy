// ARM64 pselect6 uses arrays of 64-bit words, rounded up to cover nfds.
// Keep a single poll subscription for each descriptor even if several bits
// are requested. A ready descriptor contributes once per returned set.
enum {
    SELECT_READ = FL_POLL_READ | 128, SELECT_WRITE = FL_POLL_WRITE | 512, SELECT_EXCEPT = FL_POLL_PRI,
};
static int select_lookup(struct fl_pollfd *p, struct fl_poll_source *s) {
    int rc = poll_lookup(p, s);
    if (rc)
        return rc;
    if (p->revents & 32)
        return -9;
    // poll reports HUP/ERR unconditionally. Neither is exceptional data,
    // and a hangup alone does not satisfy a write request.
    if (!(p->events & SELECT_READ))
        s->hangup = 0;
    if (!(p->events & (SELECT_READ | SELECT_WRITE)))
        s->error = 0;
    return 0;
}

static struct fl_timespec select_left(zx_time_t end) {
    int64_t ns = end - zx_clock_get_monotonic();
    return ns <= 0 ? (struct fl_timespec){0, 0}
                   : (struct fl_timespec){ns / 1000000000, ns % 1000000000};
}

// Linux ARM64 timespec64. Convert once to a monotonic deadline so retries
// caused by stale socket or interrupt notifications cannot extend the wait.
struct guest_poll_wait {
    zx_time_t deadline;
    uintptr_t remaining;
    zx_handle_t wake;
};
// A single transaction covers validation, mask installation, wake lifetime
// and completion for ppoll, pselect6 and both epoll wait ABIs.
static int poll_prepare(struct guest_poll_wait *wait, long nr, uintptr_t time,
                        uintptr_t mask, size_t size, zx_handle_t port) {
    wait->deadline = ZX_TIME_INFINITE;
    wait->remaining = 0;
    wait->wake = ZX_HANDLE_INVALID;
    if (nr == FL_epoll_pwait) {
        int ms = time;
        if (ms >= 0)
            wait->deadline = ms ? zx_deadline_after((int64_t)ms * 1000000) : 0;
    } else if (time) {
        struct fl_timespec t;
        if (__arch_copy_from_user(&t, (void *)time, sizeof t))
            return -14;
        if (t.sec < 0 || t.nsec < 0 || t.nsec >= 1000000000)
            return -22;
        if (!t.sec && !t.nsec)
            wait->deadline = 0;
        else if (t.sec <= (INT64_MAX - t.nsec) / 1000000000)
            wait->deadline = zx_deadline_after(t.sec * 1000000000 + t.nsec);
        // Linux poll_select_finish skips zero timeouts. epoll_pwait2
        // treats the caller's timespec as const, including on EINTR.
        if (wait->deadline && nr != FL_epoll_pwait2)
            wait->remaining = time;
    }
    return fl_poll_begin(mask, size, port, &wait->wake);
}
static long poll_complete(struct guest_poll_wait *wait, long result) {
    result = fl_poll_end(result);
    if (wait->remaining) {
        struct fl_timespec left = select_left(wait->deadline);
        // A read-only timeout cannot invalidate already returned readiness.
        (void)copyout(wait->remaining, &left, sizeof left);
    }
    return result;
}

static long poll_round(struct fl_pollfd *fds, unsigned count, zx_time_t deadline,
                       zx_handle_t wake, fl_poll_lookup lookup) {
    long rc;
    do {
        rc = fl_poll_wait(fds, count, deadline, wake, lookup, guest_wait_unlock, guest_wait_lock);
    } while (rc == -4 && !fl_poll_interrupted() && zx_clock_get_monotonic() < deadline);
    return rc == -4 && !fl_poll_interrupted() ? 0 : rc;
}

static long guest_ppoll(const uint64_t *x) {
    struct guest_poll_wait wait;
    int rc = poll_prepare(&wait, FL_ppoll, x[2], x[3], x[4], 0);
    if (rc)
        return rc;
    unsigned count = x[1];
    long result = count > guest_nofile_limit() ? -22 :
        poll_round((void *)x[0], count, wait.deadline, wait.wake, poll_lookup);
    return poll_complete(&wait, result);
}

static long guest_pselect6(const uint64_t *x) {
    uint64_t arg[2] = {0};
    if (x[5] && __arch_copy_from_user(arg, (void *)x[5], sizeof arg))
        return -14;
    struct guest_poll_wait wait;
    int error = poll_prepare(&wait, FL_pselect6, x[4], arg[0], arg[1], 0);
    if (error)
        return error;
    unsigned nfds = (unsigned)x[0];
    unsigned limit = guest_nofile_limit();
    if (nfds > MAXFD || (nfds > limit && fd_find(limit, 1) == MAXFD))
        return poll_complete(&wait, -22);
    size_t words = (nfds + 63) / 64, bytes = words * sizeof(uint64_t);
    uint64_t small_sets[3 * 4] = {0};
    uint64_t *storage = words <= 4 ? small_sets : calloc(3, bytes);
    if (!storage)
        return poll_complete(&wait, -12);
    struct fl_pollfd small_poll[8], *poll = small_poll;
    long result = 0;
    uint64_t *sets[3] = {0};
    for (unsigned j = 0; words && j < 3; ++j) {
        sets[j] = storage + words * j;
        if (x[1+j] && __arch_copy_from_user(sets[j], (void *)x[1+j], bytes)) {
            result = -14;
            goto done;
        }
    }
    // One far-away bit does not require 32768 poll subscriptions.
    unsigned slots = 0;
    for (unsigned i = 0; i < words; ++i)
        slots += __builtin_popcountll(sets[0][i] | sets[1][i] | sets[2][i]);
    if (slots > sizeof small_poll / sizeof *small_poll) {
        poll = calloc(slots, sizeof *poll);
        if (!poll) {
            result = -12;
            goto done;
        }
    }
    unsigned count = 0;
    for (unsigned word = 0; word < words; ++word) {
        uint64_t bits = sets[0][word] | sets[1][word] | sets[2][word];
        for (; bits; bits &= bits - 1) {
            unsigned fd = word * 64 + __builtin_ctzll(bits);
            if (fd >= nfds)
                break;
            uint64_t bit = 1UL << (fd % 64);
            unsigned events = (sets[0][word] & bit ? SELECT_READ : 0) |
                              (sets[1][word] & bit ? SELECT_WRITE : 0) |
                              (sets[2][word] & bit ? SELECT_EXCEPT : 0);
            poll[count++] = (struct fl_pollfd){fd, events, 0};
        }
    }
    if (bytes)
        memset(storage, 0, 3 * bytes);
    for (;;) {
        long rc = poll_round(poll, count, wait.deadline, wait.wake, select_lookup);
        if (rc <= 0) {
            result = rc;
            break;
        }
        for (unsigned i = 0; i < count; ++i) {
            struct fl_pollfd *p = &poll[i];
            if (p->revents & 32) {
                result = -9;
                goto done;
            }
            if (!p->revents)
                continue;
            unsigned word = (unsigned)p->fd / 64;
            uint64_t bit = 1UL << (p->fd % 64);
            if ((p->events & SELECT_READ) && (p->revents & (SELECT_READ | 8 | 16))) {
                sets[0][word] |= bit;
                ++result;
            }
            if ((p->events & SELECT_WRITE) && (p->revents & (SELECT_WRITE | 8))) {
                sets[1][word] |= bit;
                ++result;
            }
            if (p->revents & SELECT_EXCEPT) {
                sets[2][word] |= bit;
                ++result;
            }
            // Native sockets may return terminal errors for an exception-only
            // subscription. Avoid spinning while other descriptors can wake.
            if (!result)
                p->fd = -1;
        }
        if (result || zx_clock_get_monotonic() >= wait.deadline)
            break;
    }
    if (result >= 0)
        for (unsigned j = 0; j < 3; ++j)
            if (bytes && x[1+j] && copyout(x[1+j], sets[j], bytes) < 0) {
                result = -14;
                break;
            }
done:
    if (storage != small_sets)
        free(storage);
    if (poll != small_poll)
        free(poll);
    return poll_complete(&wait, result);
}
