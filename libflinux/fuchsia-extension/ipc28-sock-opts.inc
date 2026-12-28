// Linux 6.6 net/core/sock.c SOL_SOCKET option rules shared by Unix socket set/get.
// Pure value helpers; callers handle user-pointer copies and length encoding.
struct ipc28_unix_opts {
    uint64_t bools;
    int priority;
    unsigned rcvlowat;
    int linger_on, linger_sec;
};

static int ipc28_unix_bool_mask_opt(unsigned opt) {
    switch (opt) {
    case 1:  // SO_DEBUG (privilege checked separately)
    case 2:  // SO_REUSEADDR
    case 5:  // SO_DONTROUTE
    case 6:  // SO_BROADCAST
    case 9:  // SO_KEEPALIVE
    case 10: // SO_OOBINLINE
    case 11: // SO_NO_CHECK
    case 14: // SO_BSDCOMPAT
        return 1;
    default:
        return 0;
    }
}

// Return 0 handled, positive 1 not handled here, negative Linux errno.
static int ipc28_unix_opt_set(struct ipc28_unix_opts *st, unsigned level, unsigned opt,
                              int val, uint64_t eff_caps) {
    if (level != 1)
        return -95; // -EOPNOTSUPP: AF_UNIX has no protocol-level setsockopt ops.
    if (ipc28_unix_bool_mask_opt(opt)) {
        if (opt == 1 && val && !(eff_caps & (1ULL << 12)))
            return -13; // SO_DEBUG without CAP_NET_ADMIN is EACCES.
        if (val)
            st->bools |= 1ULL << opt;
        else
            st->bools &= ~(1ULL << opt);
        return 0;
    }
    switch (opt) {
    case 15: // SO_REUSEPORT is only supported on INET sockets in Linux 6.6.
        if (val)
            return -95;
        return 0;
    case 12: // SO_PRIORITY
        if ((val < 0 || val > 6) && !(eff_caps & ((1ULL << 13) | (1ULL << 12))))
            return -1;
        st->priority = val;
        return 0;
    case 18: // SO_RCVLOWAT
        st->rcvlowat = val < 0 ? 0x7fffffffu : (unsigned)(val ? val : 1);
        return 0;
    case 19: // SO_SNDLOWAT is not settable (default ENOPROTOOPT).
        return 1;
    default:
        return 1;
    }
}

static int ipc28_unix_linger_set(struct ipc28_unix_opts *st, unsigned len,
                                 int l_onoff, int l_linger) {
    if (len < 8)
        return -22;
    st->linger_on = !!l_onoff;
    st->linger_sec = l_linger < 0 ? 0 : l_linger;
    return 0;
}

static int ipc28_unix_opt_get(const struct ipc28_unix_opts *st, unsigned opt, int *val) {
    if (ipc28_unix_bool_mask_opt(opt)) {
        *val = !!(st->bools & (1ULL << opt));
        return 0;
    }
    if (opt == 12) {
        *val = st->priority;
        return 0;
    }
    if (opt == 18) {
        *val = st->rcvlowat ? st->rcvlowat : 1;
        return 0;
    }
    if (opt == 19) {
        *val = 1;
        return 0;
    }
    return 1;
}
