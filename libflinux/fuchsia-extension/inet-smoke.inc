// Only in the short integrated smoke image. Exercise the production channel
// protocol and liblinux stack without requiring commercial services or DNS.
struct smoke_packet {
    struct inet_req req;
    unsigned char bytes[328];
};
struct smoke_reply {
    struct inet_rep rep;
    unsigned char bytes[1500];
};

static int smoke_rpc(zx_handle_t ch, struct smoke_packet *p, struct smoke_reply *r,
                     zx_handle_t *handles, unsigned expected) {
    p->req.magic = INET_MAGIC;
    p->req.timeout_ns = 2000000000;
    zx_channel_call_args_t call = {
        .wr_bytes = p, .wr_num_bytes = sizeof p->req + inet_req_inline_bytes(&p->req),
        .rd_bytes = r, .rd_num_bytes = sizeof *r,
        .rd_handles = handles, .rd_num_handles = expected,
    };
    uint32_t n = 0, bytes = 0;
    int z = zx_channel_call(ch, 0, zx_deadline_after(3000000000LL), &call, &bytes, &n);
    if (z || !inet_rep_valid(&r->rep, bytes, 0)) return -5;
    if (r->rep.result < 0) return r->rep.result;
    return n == expected ? r->rep.result : -5;
}

static int smoke_open_protocol(zx_handle_t ctrl, int family, int type, unsigned protocol, zx_handle_t *pair) {
    zx_handle_t server;
    if (zx_channel_create(0, pair, &server)) return -12;
    struct inet_ctrl_open q = {.magic = INET_CTRL_MAGIC, .family = family, .type = type};
    if (family == INET_AF_PACKET) {
        q.protocol = protocol;
        q.eff_caps = INET_CAP_NET_RAW;
    }
    struct inet_ctrl_reply r;
    zx_channel_call_args_t a = {
        .wr_bytes = &q, .wr_num_bytes = sizeof q, .wr_handles = &server, .wr_num_handles = 1,
        .rd_bytes = &r, .rd_num_bytes = sizeof r, .rd_handles = pair + 1, .rd_num_handles = 1,
    };
    uint32_t n = 0, bytes = 0;
    zx_time_t end = zx_deadline_after(3000000000LL);
    struct inet_open_hs hs;
    if (zx_channel_call(ctrl, 0, end, &a, &bytes, &n) || n != 1 ||
        bytes != sizeof r || r.status ||
        zx_object_wait_one(*pair, ZX_CHANNEL_READABLE, end, NULL) ||
        zx_channel_read(*pair, 0, &hs, NULL, sizeof hs, 0, &bytes, NULL) ||
        bytes != sizeof hs || hs.magic != INET_HS_MAGIC) return -5;
    return hs.result;
}

static int smoke_open(zx_handle_t ctrl, int family, int type, zx_handle_t *pair) {
    return smoke_open_protocol(ctrl, family, type, family == INET_AF_PACKET ? 8 : 0, pair);
}

// Send a datagram larger than the inline threshold and verify every byte.
static int smoke_vmo(zx_handle_t tx, zx_handle_t rx) {
    enum { length = INET_INLINE_MAX + 4096 };
    unsigned char *data = malloc(length);
    zx_handle_t vmo = 0;
    int rc = -12;
    if (!data || zx_vmo_create(length, 0, &vmo)) goto out;
    for (int i = 0; i < length; ++i) data[i] = (unsigned char)(i * 17 + 3);
    rc = -5;
    if (zx_vmo_write(vmo, data, 0, length)) goto out;
    for (int receive = 0; receive <= 1; ++receive) {
        struct inet_req q = {.magic = INET_MAGIC, .data_len = length, .use_vmo = 1,
            .op = receive ? INET_OP_RECV : INET_OP_SEND, .timeout_ns = 2000000000};
        struct inet_rep rep;
        zx_handle_t transfer;
        if (receive && zx_vmo_op_range(vmo, ZX_VMO_OP_ZERO, 0, length, NULL, 0)) goto out;
        if (zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &transfer)) goto out;
        zx_channel_call_args_t a = {.wr_bytes = &q, .wr_num_bytes = sizeof q,
            .wr_handles = &transfer, .wr_num_handles = 1,
            .rd_bytes = &rep, .rd_num_bytes = sizeof rep};
        uint32_t n, bytes;
        if (zx_channel_call(receive ? rx : tx, 0, zx_deadline_after(3000000000LL), &a, &bytes, &n)
            || !inet_rep_valid(&rep, bytes, 1) || rep.result != length ||
            rep.data_len != (receive ? length : 0)) goto out;
    }
    memset(data, 0, length);
    if (zx_vmo_read(vmo, data, 0, length)) goto out;
    for (int i = 0; i < length; ++i)
        if (data[i] != (unsigned char)(i * 17 + 3)) goto out;
    rc = 0;
out:
    free(data);
    if (vmo) zx_handle_close(vmo);
    return rc;
}

static int smoke_loop(zx_handle_t ctrl, int family, int type) {
    zx_handle_t listener[2] = {0}, sender[2] = {0}, receiver[2] = {0}, alias = 0;
    struct smoke_reply reply;
    struct smoke_packet q = {.req = {.op = INET_OP_BIND, .addr_len = family == 2 ? 16 : 28}};
    int rc = 0, step = 0;
#define NET_CHECK(op, expected) do { step = __LINE__; rc = (op); if (rc != (expected)) goto fail; } while (0)
    NET_CHECK(smoke_open(ctrl, family, type, listener), 0);
    NET_CHECK(smoke_open(ctrl, family, type, sender), 0);
    q.req.addr[0] = family;
    if (family == 2) q.req.addr[4] = 127;
    q.req.addr[family == 2 ? 7 : 23] = 1;
    NET_CHECK(smoke_rpc(listener[0], &q, &reply, NULL, 0), 0);
    q = (struct smoke_packet){.req.op = INET_OP_GETSOCKNAME};
    NET_CHECK(smoke_rpc(listener[0], &q, &reply, NULL, 0), 0);
    struct inet_rep local = reply.rep;
    if (type == 1) {
        q = (struct smoke_packet){.req = {.op = INET_OP_LISTEN, .cmd = 2}};
        NET_CHECK(smoke_rpc(listener[0], &q, &reply, NULL, 0), 0);
    }
    q = (struct smoke_packet){.req = {.op = INET_OP_CONNECT, .addr_len = local.addr_len}};
    memcpy(q.req.addr, local.addr, local.addr_len);
    NET_CHECK(smoke_rpc(sender[0], &q, &reply, NULL, 0), 0);
    if (type == 1) {
        q = (struct smoke_packet){.req.op = INET_OP_ACCEPT};
        NET_CHECK(smoke_rpc(listener[0], &q, &reply, receiver, 2), 0);
    } else {
        memcpy(receiver, listener, sizeof receiver);
        listener[0] = listener[1] = 0;
    }
    q = (struct smoke_packet){.req = {.op = INET_OP_GETSOCKOPT, .level = 1,
                                      .optname = 3, .data_len = 4}};
    NET_CHECK(smoke_rpc(sender[0], &q, &reply, NULL, 0), 0);
    NET_CHECK(reply.rep.data_len == 4 && reply.bytes[0] == type, 1);
    q = (struct smoke_packet){.req.op = INET_OP_CLONE};
    NET_CHECK(smoke_rpc(sender[0], &q, &reply, &alias, 1), 0);
    zx_handle_close(sender[0]);
    sender[0] = 0;
    q = (struct smoke_packet){.req = {.op = INET_OP_SEND, .data_len = 5}, .bytes = "probe"};
    NET_CHECK(smoke_rpc(alias, &q, &reply, NULL, 0), 5);
    NET_CHECK(zx_object_wait_one(receiver[1], ZX_USER_SIGNAL_0,
                                 zx_deadline_after(2000000000LL), NULL), 0);
    q = (struct smoke_packet){.req = {.op = INET_OP_RECV, .data_len = 5}};
    NET_CHECK(smoke_rpc(receiver[0], &q, &reply, NULL, 0), 5);
    NET_CHECK(reply.rep.data_len == 5 && !memcmp(reply.bytes, "probe", 5), 1);
    q.req.nonblock = 1;
    NET_CHECK(smoke_rpc(receiver[0], &q, &reply, NULL, 0), -11);
    if (type == 2) NET_CHECK(smoke_vmo(alias, receiver[0]), 0);
    step = rc = 0;
fail:
    for (int i = 0; i < 2; ++i) {
        if (listener[i]) zx_handle_close(listener[i]);
        if (sender[i]) zx_handle_close(sender[i]);
        if (receiver[i]) zx_handle_close(receiver[i]);
    }
    if (alias) zx_handle_close(alias);
    char line[120];
    snprintf(line, sizeof line, "FL_INET_SMOKE family=%d type=%d step=%d rc=%d\n", family, type, step, rc);
    zx_debug_write(line, strlen(line));
    return step;
#undef NET_CHECK
}

// Real NETLINK_ROUTE socket: bind, getsockname, RTM_GETLINK dump round trip.
static int smoke_netlink(zx_handle_t ctrl) {
    struct reply_storage {
        struct inet_rep rep;
        unsigned char bytes[4096];
    } *r = calloc(1, sizeof *r);
    struct {
        struct inet_req req;
        unsigned char bytes[64];
    } q;
    zx_handle_t pair[2] = {0};
    int step = 1, rc = -5;
#define NL_CALL() do { \
        q.req.magic = INET_MAGIC; \
        q.req.timeout_ns = 2000000000; \
        uint32_t n_ = 0, b_ = 0; \
        zx_channel_call_args_t c_ = {.wr_bytes = &q, \
            .wr_num_bytes = sizeof q.req + inet_req_inline_bytes(&q.req), \
            .rd_bytes = r, .rd_num_bytes = sizeof *r}; \
        if (zx_channel_call(pair[0], 0, zx_deadline_after(3000000000LL), &c_, &b_, &n_) || \
            !inet_rep_valid(&r->rep, b_, 0)) { rc = -5; goto out; } \
        rc = r->rep.result; \
    } while (0)
    if (!r || smoke_open(ctrl, INET_AF_NETLINK, 2, pair))
        goto out;
    memset(&q, 0, sizeof q);
    q.req.op = INET_OP_BIND;
    q.req.addr_len = 12;
    q.req.addr[0] = INET_AF_NETLINK;
    step = 2;
    NL_CALL();
    if (rc) goto out;
    memset(&q, 0, sizeof q);
    q.req.op = INET_OP_GETSOCKNAME;
    step = 3;
    NL_CALL();
    if (rc || r->rep.addr_len != 12 || r->rep.addr[0] != INET_AF_NETLINK) goto out;
    step = 4;
    memset(&q, 0, sizeof q);
    unsigned nlmsg_len = 32, seq = 1;
    unsigned short type16 = 18, flags16 = 0x301; // RTM_GETLINK, NLM_F_REQUEST|NLM_F_DUMP
    memcpy(q.bytes, &nlmsg_len, 4);
    memcpy(q.bytes + 4, &type16, 2);
    memcpy(q.bytes + 6, &flags16, 2);
    memcpy(q.bytes + 8, &seq, 4);
    q.req.op = INET_OP_SEND;
    q.req.data_len = 32;
    q.req.addr_len = 12;
    q.req.addr[0] = INET_AF_NETLINK;
    NL_CALL();
    if (rc != 32) goto out;
    memset(&q, 0, sizeof q);
    q.req.op = INET_OP_RECV;
    q.req.data_len = 4096;
    step = 5;
    NL_CALL();
    if (rc <= 16) goto out;
    step = rc = 0;
out:
    for (int i = 0; i < 2; ++i)
        if (pair[i]) zx_handle_close(pair[i]);
    free(r);
    char line[96];
    int len = snprintf(line, sizeof line, "FL_NETLINK_SMOKE step=%d rc=%d\n", step, rc);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
    return step;
#undef NL_CALL
}

// Test short frames against the DHCP server on our isolated QEMU link.
// Use an unconfigured sender address. Never claim the offered lease.
static int smoke_arp(zx_handle_t ctrl, int id, const uint8_t server[4]) {
    zx_handle_t pair[2] = {0};
    int step = 1;
    int rc = smoke_open_protocol(ctrl, INET_AF_PACKET, 2, 0x0608, pair);
    struct smoke_packet q = {.req = {.op = INET_OP_BIND, .addr_len = 20,
        .addr = {INET_AF_PACKET, 0, 8, 6}}};
    struct smoke_reply r;
    if (rc)
        goto done;
    memcpy(q.req.addr + 4, &id, 4);
    step = 2;
    rc = smoke_rpc(pair[0], &q, &r, NULL, 0);
    if (rc)
        goto done;
    step = 3;
    q.req.op = INET_OP_SEND;
    q.req.addr[11] = 6;
    memset(q.req.addr + 12, 255, 6);
    q.req.data_len = 28;
    memcpy(q.bytes, (uint8_t[]){0,1,8,0,6,4,0,1}, 8);
    memcpy(q.bytes + 8, eth.mac, 6);
    memcpy(q.bytes + 24, server, 4);
    rc = smoke_rpc(pair[0], &q, &r, NULL, 0);
    if (rc != 28)
        goto done;
    step = 4;
    q = (struct smoke_packet){.req = {.op = INET_OP_RECV, .data_len = sizeof r.bytes}};
    rc = smoke_rpc(pair[0], &q, &r, NULL, 0);
    if (rc >= 28 && rc <= (int)sizeof r.bytes && r.rep.data_len == (unsigned)rc &&
        !memcmp(r.bytes, (uint8_t[]){0,1,8,0,6,4,0,2}, 8) &&
        !memcmp(r.bytes + 14, server, 4) && !memcmp(r.bytes + 18, eth.mac, 6) &&
        !memcmp(r.bytes + 24, (uint8_t[4]){0}, 4))
        step = rc = 0;
done:
    for (int i = 0; i < 2; ++i)
        if (pair[i])
            zx_handle_close(pair[i]);
    char line[96];
    int n = snprintf(line, sizeof line, "FL_ARP_SMOKE step=%d rc=%d\n", step, rc);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
    return step;
}

// Isolated user-mode networking only. Exercise the same AF_PACKET datagram
// interface as the DHCP client, without installing a lease or sending DNS.
static int smoke_dhcp(zx_handle_t ctrl) {
    if (eth.initial == -ENODEV)
        return 0;
    int id = atomic_load(&eth.result);
    if (id <= 0)
        return -1;
    zx_handle_t pair[2] = {0};
    int rc = smoke_open(ctrl, INET_AF_PACKET, 2, pair);
    int step = 1;
    if (rc)
        goto done;
    struct smoke_packet q = {.req = {.op = INET_OP_BIND, .addr_len = 20,
                                      .addr = {INET_AF_PACKET, 0, 8, 0}}};
    struct smoke_reply r;
    memcpy(q.req.addr + 4, &id, 4);
    step = 2;
    rc = smoke_rpc(pair[0], &q, &r, NULL, 0);
    if (rc)
        goto done;
    // Exercise the commercial client's interface binding and cBPF ABI
    // through liblinux. The filter admits IPv4 UDP for this test socket.
    struct smoke_packet opt = {.req = {.op = INET_OP_SETSOCKOPT, .level = INET_SOL_SOCKET,
        .optname = 25, .data_len = 40, .eff_caps = INET_CAP_NET_RAW}, .bytes = "eth0"};
    step = 5;
    rc = smoke_rpc(pair[0], &opt, &r, NULL, 0);
    if (rc)
        goto done;
    static const uint8_t udp_only[] = {
        0x30,0,0,0, 9,0,0,0, 0x15,0,0,1, 17,0,0,0,
        6,0,0,0, 255,255,0,0, 6,0,0,0, 0,0,0,0
    };
    step = 6;
    opt.req.optname = INET_SO_ATTACH_FILTER;
    opt.req.data_len = sizeof udp_only;
    memcpy(opt.bytes, udp_only, sizeof udp_only);
    rc = smoke_rpc(pair[0], &opt, &r, NULL, 0);
    if (rc)
        goto done;
    q.req.op = INET_OP_SEND;
    q.req.addr[11] = 6;
    memset(q.req.addr + 12, 255, 6);
    q.req.data_len = 328;
    static const unsigned char header[] = {
        0x45,0,1,72, 0,0,0,0, 64,17,0,0, 0,0,0,0, 255,255,255,255,
        0,68,0,67, 1,52,0,0, 1,1,6,0, 'F','L','N','T', 0,0,128,0
    };
    memcpy(q.bytes, header, sizeof header);
    unsigned sum = 0;
    for (unsigned i = 0; i < 20; i += 2)
        sum += (q.bytes[i] << 8) | q.bytes[i+1];
    while (sum >> 16)
        sum = (sum >> 16) + (sum & 65535);
    q.bytes[10] = (~sum >> 8) & 255;
    q.bytes[11] = ~sum & 255;
    memcpy(q.bytes + 56, eth.mac, 6);
    // Ask for subnet mask, routers, DNS and classless static routes.
    static const uint8_t options[] = {99,130,83,99,53,1,1,55,4,1,3,6,121,255};
    memcpy(q.bytes + 264, options, sizeof options);
    step = 3;
    rc = smoke_rpc(pair[0], &q, &r, NULL, 0);
    if (rc != 328)
        goto done;
    step = 4;
    q = (struct smoke_packet){.req = {.op = INET_OP_RECV, .data_len = sizeof r.bytes}};
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        rc = smoke_rpc(pair[0], &q, &r, NULL, 0);
        if (rc < 0)
            break;
        const unsigned char *p = r.bytes;
        if (rc < 271 || rc > (int)sizeof r.bytes || (int)r.rep.data_len != rc ||
            p[0] != 0x45 || p[9] != 17 || memcmp(p+20, (uint8_t[]){0,67,0,68}, 4) ||
            p[28] != 2 || memcmp(p+32, "FLNT", 4) || memcmp(p+56, eth.mac, 6) ||
            memcmp(p+264, (uint8_t[]){99,130,83,99}, 4))
            continue;
        for (int i = 268; i + 1 < rc;) {
            int tag = p[i++];
            if (!tag)
                continue;
            int len = p[i++];
            if (tag == 255 || i + len > rc)
                break;
            if (tag == 53 && len == 1 && p[i] == 2) {
                rc = smoke_arp(ctrl, id, p + 12);
                step = rc ? 7 : 0;
                goto done;
            }
            i += len;
        }
    }
done:
    for (int i = 0; i < 2; ++i)
        if (pair[i])
            zx_handle_close(pair[i]);
    char line[96];
    int n = snprintf(line, sizeof line, "FL_DHCP_SMOKE step=%d rc=%d\n", step, rc);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
    return step;
}
