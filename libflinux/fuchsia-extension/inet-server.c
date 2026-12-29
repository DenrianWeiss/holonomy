// Supervisor-side IP, packet and netlink backend over liblinux's real socket stack.
// Runs a fixed pool of persistent liblinux kthreads (never one kthread per
// socket, which would exhaust PAL's fixed 256 worker slots).
#include "../ipc/inet.h"
#include <liblinux/caps.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zircon/errors.h>
#include <zircon/syscalls.h>
#include <zircon/types.h>

_Static_assert(ZX_USER_SIGNAL_0 == (1u << 24) && ZX_USER_SIGNAL_5 == (1u << 29),
               "user signal ABI bits");
_Static_assert(INET_EV_SIGNAL_MASK ==
                   (ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1 | ZX_USER_SIGNAL_2 |
                    ZX_USER_SIGNAL_3 | ZX_USER_SIGNAL_4 | ZX_USER_SIGNAL_5),
               "poll signal mask");
_Static_assert(INET_ZX_ERR_NO_MEMORY == ZX_ERR_NO_MEMORY &&
                   INET_ZX_ERR_BAD_HANDLE == ZX_ERR_BAD_HANDLE &&
                   INET_ZX_ERR_TIMED_OUT == ZX_ERR_TIMED_OUT &&
                   INET_ZX_ERR_PEER_CLOSED == ZX_ERR_PEER_CLOSED,
               "zircon status codes");
_Static_assert(INET_SLOTS_PER_KTHREAD + 1 <= ZX_WAIT_MANY_MAX_ITEMS,
               "one wait_many batch covers all slots plus wake event");
_Static_assert(INET_QBUF_SIZE <= ZX_CHANNEL_MAX_MSG_BYTES,
               "request read buffer fits a maximum channel message");
_Static_assert(sizeof(struct inet_rep) + INET_INLINE_MAX + INET_CTRL_MAX <= INET_RBUF_SIZE,
               "reply build buffer fits maximum inline reply");

typedef unsigned int (*ops_poll_fn)(void *, void *, void *);
typedef int (*ops_ioctl_fn)(void *, unsigned int, unsigned long);

struct kapi {
    int (*kernel_thread)(int (*)(void *), void *, const char *, unsigned long);
    int (*sock_create_kern)(void *, int, int, int, void **);
    void *(*sock_alloc_file)(void *, unsigned, void *);
    int (*bind)(void *, const void *, int);
    int (*connect)(void *, const void *, int, int);
    int (*listen)(void *, int);
    int (*accept)(void *, void **, int);
    int (*sendmsg)(void *, void *, void *, size_t, size_t);
    int (*recvmsg)(void *, void *, void *, size_t, size_t, int);
    int (*setsockopt)(void *, int, int, int, char *, uintptr_t, unsigned int);
    int (*getsockopt)(void *, int, int, int, char *, uintptr_t, int *, uintptr_t);
    int (*getsockname)(void *, void *);
    int (*getpeername)(void *, void *);
    int (*shutdown)(void *, int);
    void (*fput)(void *);
    void (*rtnl_lock)(void);
    void (*rtnl_unlock)(void);
    void *(*dev_get_by_name)(void *, const char *);
    int (*dev_open)(void *, void *);
    int (*dev_ioctl)(void *, unsigned int, void *, void *, bool *);
    int (*dev_ifconf)(void *, void *);
    void *init_net, *init_user_ns;
    void *(*copy_net_ns)(unsigned long, void *, void *);
};

static struct kapi k;

struct deferred {
    struct deferred *next;
    struct inet_req req;
    zx_handle_t vmo;
    unsigned char *buf;
    int64_t deadline;
};

struct islot {
    void *sock, *file, *ops, *net;
    zx_handle_t ch_srv, ev_srv;
    struct deferred *def_head, *def_tail;
    unsigned ndef, signals;
    int32_t family, protocol, sock_type;
};

struct new_item {
    struct new_item *next;
    zx_handle_t ch_srv, ev_srv;
    int32_t family, type, protocol;
    unsigned netns;
    uint64_t eff_caps;
};

struct iworker {
    pthread_mutex_t lock;
    struct new_item *new_head, *new_tail;
    unsigned count;
    int spawned;
    zx_handle_t wake_ev;
    struct islot slots[INET_SLOTS_PER_KTHREAD];
    unsigned char *qbuf, *rbuf, *ctrlbuf;
};

static struct iworker workers[INET_KTHREADS];
static _Atomic unsigned rr_cursor;
static pthread_once_t lo_once = PTHREAD_ONCE_INIT;

static inline int is_err_ptr(const void *p) {
    return (uintptr_t)p >= (uintptr_t)-4095L;
}

#include "inet-netns.inc"

static ops_poll_fn slot_poll_fn(const struct islot *s) {
    ops_poll_fn fn = NULL;
    void *p = *(void **)((char *)s->ops + INET_OPS_POLL_OFF);
    memcpy(&fn, &p, sizeof fn);
    return fn;
}

static ops_ioctl_fn slot_ioctl_fn(const struct islot *s) {
    ops_ioctl_fn fn = NULL;
    void *p = *(void **)((char *)s->ops + INET_OPS_IOCTL_OFF);
    memcpy(&fn, &p, sizeof fn);
    return fn;
}

static void refresh_poll(struct islot *s) {
    if (!s->sock || !s->ops || !s->file || !s->ev_srv)
        return;
    ops_poll_fn poll = slot_poll_fn(s);
    if (!poll)
        return;
    uint64_t pt[2] = {0, UINT32_MAX};
    unsigned m = poll(s->file, s->sock, pt);
    uint32_t bits = inet_poll_signal_bits(m);
    if (s->signals != bits) {
        if (!zx_object_signal(s->ev_srv, INET_EV_SIGNAL_MASK & ~bits, bits))
            s->signals = bits;
    }
}

static int connect_status(struct islot *s) {
    uint64_t pt[2] = {0, UINT32_MAX};
    ops_poll_fn poll = slot_poll_fn(s);
    unsigned m = poll ? poll(s->file, s->sock, pt) : 0;
    if (!(m & (0x104u | 0x10u | 0x8u)))
        return -INET_EINPROGRESS;
    int soerr = 0, olen = 4;
    int rc = k.getsockopt(s->sock, 0, INET_SOL_SOCKET, INET_SO_ERROR,
                          (char *)&soerr, 1, &olen, 1);
    if (rc < 0)
        return rc;
    return soerr > 0 ? -soerr : 0;
}

static void free_deferred(struct deferred *d) {
    if (d->vmo)
        zx_handle_close(d->vmo);
    free(d->buf);
    free(d);
}

static void slot_destroy(struct iworker *w, struct islot *s) {
    while (s->def_head) {
        struct deferred *d = s->def_head;
        s->def_head = d->next;
        free_deferred(d);
    }
    s->def_tail = NULL;
    s->signals = s->ndef = 0;
    void *file = s->file;
    s->file = s->sock = s->ops = s->net = NULL;
    s->family = s->protocol = s->sock_type = 0;
    // Aliases always belong to this worker. Drop the kernel file once.
    for (unsigned i = 0; file && i < INET_SLOTS_PER_KTHREAD; ++i)
        if (w->slots[i].file == file)
            file = NULL;
    if (file)
        k.fput(file);
    if (s->ch_srv)
        zx_handle_close(s->ch_srv);
    if (s->ev_srv)
        zx_handle_close(s->ev_srv);
    s->ch_srv = s->ev_srv = 0;
    pthread_mutex_lock(&w->lock);
    if (w->count)
        --w->count;
    pthread_mutex_unlock(&w->lock);
}

static struct islot *find_free_slot(struct iworker *w, int *index_out) {
    for (int i = 0; i < INET_SLOTS_PER_KTHREAD; ++i)
        if (!w->slots[i].ch_srv) {
            if (index_out)
                *index_out = i;
            return &w->slots[i];
        }
    return NULL;
}

// Executes one nonblocking kernel attempt. vmo_h is borrowed for VMO output
// (recv/getsockopt) and owned by the caller afterwards. src_ctrl and src_data
// point to kthread-local input buffers. Returns reply message byte length and
// writes out handles into reply_hs (2 only for a new accepted socket).
// Commands handled by dev_ioctl that touch only embedded ifr fields (never data
// or ifr_data), so abuf on the supervisor stack and a NULL data slot are safe.
static int dev_ioctl_inline_cmd(unsigned cmd) {
    switch (cmd) {
    case 0x8910: // SIOCGIFNAME
    case 0x8913: // SIOCGIFFLAGS
    case 0x8914: // SIOCSIFFLAGS
    case 0x891d: // SIOCGIFMETRIC
    case 0x891e: // SIOCSIFMETRIC
    case 0x8921: // SIOCGIFMTU
    case 0x8922: // SIOCSIFMTU
    case 0x8923: // SIOCSIFNAME
    case 0x8924: // SIOCSIFHWADDR
    case 0x8927: // SIOCGIFHWADDR
    case 0x8933: // SIOCGIFINDEX
    case 0x8942: // SIOCGIFTXQLEN
    case 0x8943: // SIOCSIFTXQLEN
        return 1;
    default:
        return 0;
    }
}

// Count delivered DNS replies by outcome. No names, addresses, IDs or
// message bodies leave the guest. Exclude peeks and partial headers.
static void inet_dns_result(int family, const unsigned char *peer, int size,
                            const unsigned char *data, size_t n, unsigned pid) {
    if (!((family == INET_AF_INET && size == 16) ||
          (family == INET_AF_INET6 && size == 28)) ||
        peer[2] || peer[3] != 53 || n < 12 || !(data[2] & 0x80))
        return;
    static _Atomic unsigned samples[16][2];
    unsigned code = data[3] & 15, answers = !!(data[6] | data[7]);
    unsigned sample = 1 + atomic_fetch_add(&samples[code][answers], 1);
    if (sample > 8 && (sample & (sample - 1)))
        return;
    char line[112];
    int len = snprintf(line, sizeof line,
        "FL_DNS_REPLY pid=%u code=%u answers=%u truncated=%u n=%u\n",
        pid, code, answers, !!(data[2] & 2), sample);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, len);
}

// Read-only observation of kernel-produced NETLINK_ROUTE replies. Linux struct
// nlmsghdr is 16 bytes (len,type,flags,seq,pid); NLMSG_ERROR carries int error at
// offset 16. Never mutate or drop reply bytes.
static void inet_log_nlmsg_errors(const void *buf, size_t len, uint32_t pid) {
    static _Atomic unsigned nl_err_lines;
    const unsigned char *p = (const unsigned char *)buf;
    size_t off = 0;
    while (p && len - off >= 16u) {
        uint32_t nlmsg_len = 0, seq = 0;
        uint16_t type = 0;
        memcpy(&nlmsg_len, p + off, 4);
        memcpy(&type, p + off + 4, 2);
        memcpy(&seq, p + off + 8, 4);
        if (nlmsg_len < 16u || nlmsg_len > len - off)
            break;
        if (type == 2u && nlmsg_len >= 20u) {
            int32_t err = 0;
            memcpy(&err, p + off + 16, 4);
            if (err != 0) {
                unsigned n = atomic_fetch_add(&nl_err_lines, 1);
                if (n < 64u) {
                    uint16_t req_type = 0;
                    int32_t ifindex = 0;
                    if (nlmsg_len >= 26u)
                        memcpy(&req_type, p + off + 24, 2);
                    if (nlmsg_len >= 44u)
                        memcpy(&ifindex, p + off + 40, 4);
                    char line[128];
                    int m = snprintf(line, sizeof line,
                                     "FL_NL_ERROR pid=%u seq=%u req=%u idx=%d rc=%d\n",
                                     (unsigned)pid, (unsigned)seq, (unsigned)req_type,
                                     (int)ifindex, (int)err);
                    if (m > 0)
                        zx_debug_write(line, (size_t)m < sizeof line ? (size_t)m : sizeof line - 1);
                }
            }
        }
        size_t step = ((size_t)nlmsg_len + 3u) & ~(size_t)3u;
        if (step > len - off)
            break;
        off += step;
    }
}

static int run_once_body(struct iworker *w, struct islot *s, const struct inet_req *r,
                         int retry, const void *src_ctrl, const void *src_data,
                         zx_handle_t vmo_h, unsigned char *rbuf,
                         zx_handle_t *reply_hs, unsigned *reply_nhs,
                         int *new_slot_idx) {
    struct inet_rep *rep = (struct inet_rep *)rbuf;
    unsigned char *tail = rbuf + sizeof(struct inet_rep);
    memset(rep, 0, sizeof *rep);
    rep->txid = r->txid;
    rep->magic = INET_MAGIC;
    *reply_nhs = 0;
    *new_slot_idx = -1;

    switch (r->op) {
    case INET_OP_BIND:
        rep->result = k.bind(s->sock, r->addr, (int)r->addr_len);
        break;
    case INET_OP_CONNECT:
        rep->result = retry ? connect_status(s) :
            k.connect(s->sock, r->addr, (int)r->addr_len, (int)INET_O_NONBLOCK);
        break;
    case INET_OP_LISTEN:
        rep->result = k.listen(s->sock, (int)r->cmd);
        break;
    case INET_OP_CLONE: {
        int idx;
        struct islot *alias = find_free_slot(w, &idx);
        if (!alias) {
            rep->result = -INET_EMFILE;
            break;
        }
        zx_handle_t ev;
        if (zx_handle_duplicate(s->ev_srv, ZX_RIGHT_SAME_RIGHTS, &ev)) {
            rep->result = -INET_ENOMEM;
            break;
        }
        if (zx_channel_create(0, &alias->ch_srv, &reply_hs[0])) {
            zx_handle_close(ev);
            rep->result = -INET_ENOMEM;
            break;
        }
        alias->ev_srv = ev;
        alias->signals = s->signals;
        alias->sock = s->sock;
        alias->file = s->file;
        alias->ops = s->ops;
        alias->net = s->net;
        alias->family = s->family;
        alias->protocol = s->protocol;
        alias->sock_type = s->sock_type;
        *reply_nhs = 1;
        *new_slot_idx = idx;
        break;
    }
    case INET_OP_ACCEPT: {
        int slot_idx = -1;
        struct islot *ns = find_free_slot(w, &slot_idx);
        if (!ns) {
            rep->result = -INET_EMFILE;
            break;
        }
        void *newsock = NULL;
        int rc = k.accept(s->sock, &newsock, (int)INET_O_NONBLOCK);
        if (rc != 0) {
            rep->result = rc;
            break;
        }
        void *nfile = k.sock_alloc_file(newsock, 0, NULL);
        if (is_err_ptr(nfile)) {
            // sock_alloc_file already released newsock on error.
            rep->result = (int)(intptr_t)nfile;
            break;
        }
        zx_handle_t nch_srv = 0, nch_cli = 0, nev_srv = 0, nev_cli = 0;
        int zrc = zx_channel_create(0, &nch_srv, &nch_cli);
        if (!zrc)
            zrc = zx_event_create(0, &nev_srv);
        if (!zrc)
            zrc = zx_handle_duplicate(nev_srv, ZX_RIGHT_SAME_RIGHTS, &nev_cli);
        if (zrc) {
            k.fput(nfile);
            if (nch_srv) zx_handle_close(nch_srv);
            if (nch_cli) zx_handle_close(nch_cli);
            if (nev_srv) zx_handle_close(nev_srv);
            if (nev_cli) zx_handle_close(nev_cli);
            rep->result = -INET_ENOMEM;
            break;
        }
        ns->sock = newsock;
        ns->file = nfile;
        ns->ops = *(void **)((char *)newsock + INET_SOCK_OPS_OFF);
        ns->net = s->net;
        ns->family = s->family;
        ns->protocol = s->protocol;
        ns->sock_type = s->sock_type;
        ns->ch_srv = nch_srv;
        ns->ev_srv = nev_srv;
        ns->def_head = ns->def_tail = NULL;
        ns->ndef = 0;
        refresh_poll(ns);
        unsigned char abuf[INET_ADDR_MAX];
        memset(abuf, 0, sizeof abuf);
        int alen = k.getpeername(newsock, abuf);
        if (alen > 0) {
            uint32_t n = (uint32_t)alen > sizeof abuf ? sizeof abuf : (uint32_t)alen;
            rep->addr_len = n;
            memcpy(rep->addr, abuf, n);
        }
        reply_hs[0] = nch_cli;
        reply_hs[1] = nev_cli;
        *reply_nhs = 2;
        *new_slot_idx = slot_idx;
        rep->result = 0;
        break;
    }
    case INET_OP_GETSOCKNAME:
    case INET_OP_GETPEERNAME: {
        unsigned char name[INET_ADDR_MAX];
        memset(name, 0, sizeof name);
        int len = r->op == INET_OP_GETSOCKNAME ? k.getsockname(s->sock, name)
                                              : k.getpeername(s->sock, name);
        if (len < 0) {
            rep->result = len;
        } else {
            uint32_t n = (uint32_t)len > sizeof name ? sizeof name : (uint32_t)len;
            rep->result = 0;
            rep->addr_len = n;
            memcpy(rep->addr, name, n);
        }
        break;
    }
    case INET_OP_SHUTDOWN:
        rep->result = k.shutdown(s->sock, (int)r->cmd);
        break;
    case INET_OP_SETSOCKOPT: {
        const void *arg = src_data;
        unsigned size = r->data_len;
        struct inet_fprog program = {0};
        if (inet_filter_option(r->level, r->optname)) {
            if (!src_data || !size || size % INET_FILTER_INSN_SIZE ||
                size > INET_FILTER_INSN_SIZE * INET_FILTER_MAX) {
                rep->result = -INET_EINVAL;
                break;
            }
            // Both inline and VMO-backed requests are local snapshots here.
            // Linux validates and copies the classic BPF program synchronously.
            program.count = size / INET_FILTER_INSN_SIZE;
            program.insns = (uintptr_t)src_data;
            arg = &program;
            size = sizeof program;
        }
        rep->result = k.setsockopt(s->sock, 0, r->level, r->optname,
                                   (char *)arg, 1, size);
        break;
    }
    case INET_OP_GETSOCKOPT: {
        size_t cap = r->data_len;
        // Small options go straight into the outgoing message.
        char *obuf = r->use_vmo ? malloc(cap) : (char *)tail;
        if (!obuf) {
            rep->result = -INET_ENOMEM;
            break;
        }
        int filter = r->level == INET_SOL_SOCKET && r->optname == INET_SO_ATTACH_FILTER;
        int olen = (int)(filter ? cap / INET_FILTER_INSN_SIZE : cap);
        int grc = k.getsockopt(s->sock, 0, r->level, r->optname, obuf, 1, &olen, 1);
        if (grc < 0) {
            rep->result = grc;
        } else {
            size_t copy = olen > 0 ? (size_t)olen : 0;
            // SO_GET_FILTER with length zero asks for the instruction count only.
            if (filter)
                copy = cap ? copy * INET_FILTER_INSN_SIZE : 0;
            if (copy > cap)
                copy = cap;
            rep->result = 0;
            rep->out_len = olen;
            rep->data_len = (uint32_t)copy;
            if (r->use_vmo) {
                if (copy && zx_vmo_write(vmo_h, obuf, 0, copy)) {
                    rep->result = -INET_EFAULT;
                    rep->data_len = 0;
                }
            }
        }
        if (r->use_vmo) free(obuf);
        break;
    }
    case INET_OP_SEND: {
        struct k_msghdr m;
        memset(&m, 0, sizeof m);
        m.msg_name = r->addr_len ? (void *)r->addr : NULL;
        m.msg_namelen = (int)r->addr_len;
        m.msg_control = r->ctrl_len ? (void *)src_ctrl : NULL;
        m.msg_controllen = r->ctrl_len;
        m.msg_flags = r->flags | INET_MSG_DONTWAIT | INET_MSG_NOSIGNAL;
        struct k_vec v;
        v.iov_base = (void *)(src_data ? src_data : (const void *)rbuf);
        v.iov_len = r->data_len;
        rep->result = k.sendmsg(s->sock, &m, &v, 1, r->data_len);
        break;
    }
    case INET_OP_RECV: {
        size_t ksize = r->data_len < INET_KREAD_MAX ? r->data_len : INET_KREAD_MAX;
        void *vbuf = r->use_vmo ? malloc(ksize ? ksize : 1) : tail;
        if (!vbuf) {
            rep->result = -INET_ENOMEM;
            break;
        }
        unsigned char name[INET_ADDR_MAX];
        memset(name, 0, sizeof name);
        struct k_msghdr m;
        memset(&m, 0, sizeof m);
        m.msg_name = name;
        m.msg_namelen = (int)sizeof name;
        m.msg_control = r->ctrl_len ? w->ctrlbuf : NULL;
        m.msg_controllen = r->ctrl_len;
        m.msg_flags = 0;
        struct k_vec v = {vbuf, ksize};
        int flags = (int)(r->flags | INET_MSG_DONTWAIT);
        int rrc = k.recvmsg(s->sock, &m, &v, 1, ksize, flags);
        if (rrc >= 0) {
            size_t copy = (size_t)rrc < ksize ? (size_t)rrc : ksize;
            if (s->family == INET_AF_NETLINK && s->protocol == 0 && copy)
                inet_log_nlmsg_errors(vbuf, copy, r->aux);
            if (!(flags & INET_MSG_PEEK) && s->sock_type == 2 &&
                (s->protocol == 0 || s->protocol == 17))
                inet_dns_result(s->family, name, m.msg_namelen, vbuf, copy, r->aux);
            size_t ccopy = m.msg_controllen <= r->ctrl_len ? r->ctrl_len - m.msg_controllen : 0;
            if (ccopy > r->ctrl_len)
                ccopy = r->ctrl_len;
            rep->result = rrc;
            rep->data_len = (uint32_t)copy;
            rep->msg_flags = m.msg_flags;
            rep->out_len = (int)ccopy;
            uint32_t n = m.msg_namelen > 0 && m.msg_namelen <= (int)sizeof name ?
                             (uint32_t)m.msg_namelen : 0;
            rep->addr_len = n;
            if (n)
                memcpy(rep->addr, name, n);
            if (r->use_vmo) {
                if (copy && zx_vmo_write(vmo_h, vbuf, 0, copy)) {
                    rep->result = -INET_EFAULT;
                    copy = 0;
                    rep->data_len = 0;
                }
                if (ccopy)
                    memcpy(tail, w->ctrlbuf, ccopy);
            } else if (ccopy) {
                memmove(tail + copy, w->ctrlbuf, ccopy);
            }
            rep->ctrl_len = (uint32_t)ccopy;
        } else {
            rep->result = rrc;
        }
        if (r->use_vmo)
            free(vbuf);
        break;
    }
    case INET_OP_IOCTL: {
        if (r->cmd == INET_SIOCGIFCONF) {
            unsigned char *list = r->use_vmo ? malloc(r->data_len) : tail;
            if (!list) {
                rep->result = -INET_ENOMEM;
                break;
            }
            struct inet_ifconf conf = {.len = (int)r->data_len,
                                       .buffer = r->aux ? (uintptr_t)list : 0};
            rep->result = k.dev_ifconf(s->net, &conf);
            if (!rep->result) {
                rep->out_len = conf.len;
                if (conf.len < 0 || (r->aux && (unsigned)conf.len > r->data_len))
                    rep->result = -INET_EIO;
                else if (r->aux && r->use_vmo && zx_vmo_write(vmo_h, list, 0, conf.len))
                    rep->result = -INET_EFAULT;
                else if (r->aux)
                    rep->data_len = (uint32_t)conf.len;
            }
            if (r->use_vmo)
                free(list);
            break;
        }
        _Alignas(8) unsigned char abuf[INET_ARPREQ_BYTES];
        memset(abuf, 0, sizeof abuf);
        size_t inlen = r->data_len < sizeof abuf ? r->data_len : sizeof abuf;
        if (src_data && inlen)
            memcpy(abuf, src_data, inlen);
        int irc;
        bool copyout_ok = true;
        if (dev_ioctl_inline_cmd(r->cmd)) {
            // dev_ioctl(net, cmd, ifr, data, need_copyout): ifr is a kernel
            // buffer, data is only used by commands outside this inline set.
            // Kernel CAP_NET_ADMIN checks run under the caller's caps in run_once.
            bool need_copyout = true;
            irc = k.dev_ioctl(s->net, r->cmd, abuf, NULL, &need_copyout);
            if (irc == -515) // -ENOIOCTLCMD
                irc = -INET_ENOTTY;
            copyout_ok = need_copyout;
        } else {
            // IPv4 address, mask, broadcast, peer and ARP updates, and
            // IPv6 address add/delete take input only. The caller may pass
            // a read-only argument, so do not echo those buffers.
            switch (r->cmd) {
            case 0x8916: case 0x8918: case 0x891a: case 0x891c:
            case 0x8936: case 0x8953: case 0x8955:
                copyout_ok = false;
                break;
            }
            ops_ioctl_fn fn = slot_ioctl_fn(s);
            irc = fn ? fn(s->sock, r->cmd, (unsigned long)(uintptr_t)abuf) : -515;
            if (irc == -515)
                irc = -INET_ENOTTY;
        }
        rep->result = irc;
        if (irc == 0 && copyout_ok) {
            size_t copy = inlen;
            rep->data_len = (uint32_t)copy;
            if (copy)
                memcpy(tail, abuf, copy);
        }
        break;
    }
    default:
        rep->result = -INET_EINVAL;
        break;
    }

    if (*new_slot_idx >= 0) {
        pthread_mutex_lock(&w->lock);
        ++w->count;
        pthread_mutex_unlock(&w->lock);
    }
    uint32_t tail_bytes = r->use_vmo ? rep->ctrl_len : rep->data_len + rep->ctrl_len;
    return (int)(sizeof(struct inet_rep) + tail_bytes);
}

// Linux sock_setsockopt/capable() consults the calling thread's credentials.
// Guest requests execute on liblinux kthreads whose default PAL cred_ext is
// empty, which made every capability-checked option fail with EPERM. Bind the
// caller's effective capability mask for the duration of the kernel call.
#define INET_CAP_DOMAIN_SID 0x4e455443u
#define INET_CAP_DOMAIN_MASK ((1ULL << 41) - 1)
static int run_once(struct iworker *w, struct islot *s, const struct inet_req *r,
                    int retry, const void *src_ctrl, const void *src_data,
                    zx_handle_t vmo_h, unsigned char *rbuf,
                    zx_handle_t *reply_hs, unsigned *reply_nhs,
                    int *new_slot_idx) {
    (void)fl_caps_domain(INET_CAP_DOMAIN_SID, INET_CAP_DOMAIN_MASK);
    (void)fl_caps_enter(INET_CAP_DOMAIN_SID, r->eff_caps & INET_CAP_DOMAIN_MASK);
    int out = run_once_body(w, s, r, retry, src_ctrl, src_data, vmo_h, rbuf,
                            reply_hs, reply_nhs, new_slot_idx);
    fl_caps_leave();
    return out;
}

static int deliver(struct iworker *w, struct islot *s, int rep_bytes,
                   zx_handle_t *rhs, unsigned rnh, int new_slot_idx) {
    int wrc = zx_channel_write(s->ch_srv, 0, w->rbuf, (uint32_t)rep_bytes,
                               rnh ? rhs : NULL, rnh);
    if (wrc) {

        if (new_slot_idx >= 0)
            slot_destroy(w, &w->slots[new_slot_idx]);
    }
    return wrc;
}

static void defer_inputs(const struct deferred *d, const void **in_ctrl,
                         const void **in_data) {
    *in_ctrl = d->req.op == INET_OP_SEND && d->buf ? d->buf : NULL;
    *in_data = d->buf ? d->buf + (d->req.op == INET_OP_SEND ? d->req.ctrl_len : 0) : NULL;
}

static void run_deferred(struct iworker *w, struct islot *s) {
    struct deferred *d = s->def_head, *prev = NULL;
    while (d) {
        struct deferred *next = d->next;
        int done = 0;
        int64_t now = zx_clock_get_monotonic();
        if (now >= d->deadline) {
            struct inet_rep rep;
            memset(&rep, 0, sizeof rep);
            rep.txid = d->req.txid;
            rep.magic = INET_MAGIC;
            rep.result = inet_timeout_errno(d->req.op);
            zx_channel_write(s->ch_srv, 0, &rep, sizeof rep, NULL, 0);
            done = 1;
        } else {
            const void *in_ctrl = NULL, *in_data = NULL;
            defer_inputs(d, &in_ctrl, &in_data);
            zx_handle_t rhs[2] = {0, 0};
            unsigned rnh = 0;
            int new_slot_idx = -1;
            int rep_bytes = run_once(w, s, &d->req, 1, in_ctrl, in_data, d->vmo,
                                     w->rbuf, rhs, &rnh, &new_slot_idx);
            struct inet_rep *rep = (struct inet_rep *)w->rbuf;
            int act = inet_defer_decide(d->req.op, rep->result, 0,
                                        d->req.data_len, d->deadline, now);
            if (act != INET_ACT_DEFER) {
                if (act == INET_ACT_TIMEOUT)
                    rep->result = inet_timeout_errno(d->req.op);
                deliver(w, s, rep_bytes, rhs, rnh, new_slot_idx);
                done = 1;
            }
        }
        if (done) {
            if (prev)
                prev->next = next;
            else
                s->def_head = next;
            if (s->def_tail == d)
                s->def_tail = prev;
            if (s->ndef)
                --s->ndef;
            free_deferred(d);
        } else {
            prev = d;
        }
        d = next;
    }
}

static void process_message(struct iworker *w, struct islot *s, uint32_t bytes,
                            zx_handle_t *handles, uint32_t nh) {
    struct inet_req req;
    memset(&req, 0, sizeof req);
    size_t copy = bytes < sizeof req ? bytes : sizeof req;
    memcpy(&req, w->qbuf, copy);

    if (req.magic == INET_MAGIC && req.op == INET_OP_CLOSE) {
        if (nh)
            zx_handle_close_many(handles, nh);
        slot_destroy(w, s);
        return;
    }
    if (!inet_req_valid(&req, bytes, nh)) {
        if (nh)
            zx_handle_close_many(handles, nh);
        struct inet_rep rep;
        memset(&rep, 0, sizeof rep);
        rep.txid = req.txid;
        rep.magic = INET_MAGIC;
        rep.result = -INET_EINVAL;
        zx_channel_write(s->ch_srv, 0, &rep, sizeof rep, NULL, 0);
        return;
    }

    int nonblock = req.nonblock || !!(req.flags & INET_MSG_DONTWAIT);
    zx_handle_t vmo_h = req.use_vmo ? handles[0] : 0;
    unsigned char *owned_buf = NULL;
    const void *in_ctrl = NULL, *in_data = NULL;
    struct inet_rep *out = (struct inet_rep *)w->rbuf;

    if (req.use_vmo && (req.op == INET_OP_SEND || req.op == INET_OP_SETSOCKOPT)) {
        size_t clen = req.op == INET_OP_SEND ? req.ctrl_len : 0;
        owned_buf = malloc(clen + req.data_len);
        int read_ok = owned_buf && !zx_vmo_read(vmo_h, owned_buf + clen, 0, req.data_len);
        zx_handle_close(vmo_h);
        vmo_h = 0;
        if (!read_ok) {
            free(owned_buf);
            memset(out, 0, sizeof *out);
            out->txid = req.txid;
            out->magic = INET_MAGIC;
            out->result = owned_buf ? -INET_EFAULT : -INET_ENOMEM;
            zx_channel_write(s->ch_srv, 0, out, sizeof *out, NULL, 0);
            return;
        }
        if (clen)
            memcpy(owned_buf, w->qbuf + sizeof(struct inet_req), clen);
        in_ctrl = clen ? owned_buf : NULL;
        in_data = owned_buf + clen;
    } else {
        const unsigned char *tail = w->qbuf + sizeof(struct inet_req);
        in_ctrl = req.op == INET_OP_SEND && req.ctrl_len ? tail : NULL;
        size_t off = req.op == INET_OP_SEND ? req.ctrl_len : 0;
        in_data = (req.op == INET_OP_SEND || req.op == INET_OP_SETSOCKOPT ||
                   req.op == INET_OP_IOCTL) ? tail + off : NULL;
    }

    zx_handle_t rhs[2] = {0, 0};
    unsigned rnh = 0;
    int new_slot_idx = -1;
    int rep_bytes = run_once(w, s, &req, 0, in_ctrl, in_data, vmo_h, w->rbuf,
                             rhs, &rnh, &new_slot_idx);
    int64_t now = zx_clock_get_monotonic();
    int64_t budget = inet_wait_budget_ns(nonblock, req.timeout_ns);
    int64_t deadline = nonblock ? 0 : now + budget;
    int act = inet_defer_decide(req.op, out->result, nonblock, req.data_len,
                                deadline, now);
    if (req.op != INET_OP_SEND && req.op != INET_OP_RECV &&
        req.op != INET_OP_CONNECT && req.op != INET_OP_ACCEPT)
        act = INET_ACT_REPLY;

    int queued = 0;
    if (act == INET_ACT_DEFER && s->ndef < INET_MAX_DEFER_PER_SLOT) {
        struct deferred *d = calloc(1, sizeof *d);
        int buf_ok = 1;
        if (d && (req.op == INET_OP_SEND || req.op == INET_OP_SETSOCKOPT)) {
            if (owned_buf) {
                d->buf = owned_buf;
                owned_buf = NULL;
            } else {
                size_t clen = req.op == INET_OP_SEND ? req.ctrl_len : 0;
                d->buf = malloc(clen + req.data_len);
                if (!d->buf)
                    buf_ok = 0;
                else {
                    if (clen)
                        memcpy(d->buf, in_ctrl, clen);
                    if (req.data_len)
                        memcpy(d->buf + clen, in_data, req.data_len);
                }
            }
        }
        if (d && buf_ok) {
            d->req = req;
            d->deadline = deadline;
            d->vmo = vmo_h;
            vmo_h = 0;
            if (s->def_tail)
                s->def_tail->next = d;
            else
                s->def_head = d;
            s->def_tail = d;
            ++s->ndef;
            queued = 1;
        } else {
            if (d) free(d->buf);
            free(d);
        }
    }

    if (!queued) {
        if (act == INET_ACT_TIMEOUT)
            out->result = inet_timeout_errno(req.op);
        deliver(w, s, rep_bytes, rhs, rnh, new_slot_idx);
    }
    if (vmo_h)
        zx_handle_close(vmo_h);
    free(owned_buf);
}

static void process_new(struct iworker *w, struct new_item *it) {
    struct islot *s = find_free_slot(w, NULL);
    void *sock = NULL, *file = NULL, *net = NULL;
    int rc;
    // Keep unused workers asleep without per-thread message allocations.
    if (!w->qbuf) w->qbuf = malloc(INET_QBUF_SIZE);
    if (!w->rbuf) w->rbuf = malloc(INET_RBUF_SIZE);
    if (!w->ctrlbuf) w->ctrlbuf = malloc(INET_CTRL_MAX);
    if (!w->qbuf || !w->rbuf || !w->ctrlbuf)
        rc = -INET_ENOMEM;
    else if (!s)
        rc = -INET_EMFILE;
    else {
        rc = inet_open_check(it->family, it->type, it->eff_caps);
        if (!rc)
            rc = inet_socket_net(it->netns, &net);
        if (!rc)
            rc = fl_caps_domain(INET_CAP_DOMAIN_SID, INET_CAP_DOMAIN_MASK);
        if (!rc)
            rc = fl_caps_enter(INET_CAP_DOMAIN_SID, it->eff_caps & INET_CAP_DOMAIN_MASK);
        if (!rc) {
            rc = k.sock_create_kern(net, it->family, it->type, it->protocol, &sock);
            fl_caps_leave();
        }
        if (rc == 0) {
            file = k.sock_alloc_file(sock, 0, NULL);
            if (is_err_ptr(file)) {
                rc = (int)(intptr_t)file;
                file = NULL;
            }
        }
    }
    struct inet_open_hs hs = {INET_HS_MAGIC, rc};
    int wrc = zx_channel_write(it->ch_srv, 0, &hs, sizeof hs, NULL, 0);
    if (!rc && !wrc && s) {
        s->sock = sock;
        s->file = file;
        s->ops = *(void **)((char *)sock + INET_SOCK_OPS_OFF);
        s->ch_srv = it->ch_srv;
        s->ev_srv = it->ev_srv;
        s->net = net;
        s->family = it->family;
        s->protocol = it->protocol;
        s->sock_type = it->type & 15;
        s->def_head = s->def_tail = NULL;
        s->ndef = 0;
        it->ch_srv = it->ev_srv = 0;
        refresh_poll(s);
    } else {
        if (file)
            k.fput(file);
        if (it->ch_srv)
            zx_handle_close(it->ch_srv);
        if (it->ev_srv)
            zx_handle_close(it->ev_srv);
        it->ch_srv = it->ev_srv = 0;
        pthread_mutex_lock(&w->lock);
        if (w->count)
            --w->count;
        pthread_mutex_unlock(&w->lock);
    }
    free(it);
}

static void bring_up_loopback(void) {
    int rc = -1;
    void *dev = NULL;
    k.rtnl_lock();
    dev = k.dev_get_by_name(k.init_net, "lo");
    if (dev)
        rc = k.dev_open(dev, NULL);
    k.rtnl_unlock();

    // Real loopback UDP bind exercises the stack from a kthread context.
    int brc = -1, port = 0;
    void *sock = NULL, *file = NULL;
    if (k.sock_create_kern(k.init_net, INET_AF_INET, 2, 0, &sock) == 0) {
        unsigned char sa[16] = {0};
        sa[0] = INET_AF_INET;
        sa[4] = 127;
        sa[7] = 1;
        brc = k.bind(sock, sa, sizeof sa);
        file = k.sock_alloc_file(sock, 0, NULL);
        if (is_err_ptr(file))
            file = NULL;
        if (brc == 0 && file) {
            unsigned char got[32] = {0};
            if (k.getsockname(sock, got) >= 0)
                port = (got[2] << 8) | got[3];
        }
        if (file)
            k.fput(file);
    }
    char line[160];
    int n = snprintf(line, sizeof line, "FL_INET_LO dev=%d open_rc=%d bind_rc=%d port=%d\n",
                     dev != NULL, rc, brc, port);
    size_t len = n > 0 && (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
    zx_debug_write(line, len);
}

static void once_lo_wrapper(void) {
    bring_up_loopback();
}

static int inet_kthread_main(void *arg) {
    struct iworker *w = arg;
    pthread_once(&lo_once, once_lo_wrapper);

    for (;;) {
        zx_object_signal(w->wake_ev, ZX_USER_SIGNAL_0, 0);
        for (;;) {
            pthread_mutex_lock(&w->lock);
            struct new_item *it = w->new_head;
            if (it) {
                w->new_head = it->next;
                if (!w->new_head)
                    w->new_tail = NULL;
            }
            pthread_mutex_unlock(&w->lock);
            if (!it)
                break;
            process_new(w, it);
        }

        if (w->qbuf && w->rbuf && w->ctrlbuf) {
            for (int i = 0; i < INET_SLOTS_PER_KTHREAD; ++i) {
                struct islot *s = &w->slots[i];
                if (!s->ch_srv)
                    continue;
                for (int budget = 0; budget < 64 && s->ch_srv; ++budget) {
                    zx_handle_t hs[4] = {0};
                    uint32_t bytes = 0, nh = 0;
                    int rc = zx_channel_read(s->ch_srv, 0, w->qbuf, hs,
                                             INET_QBUF_SIZE, 4, &bytes, &nh);
                    if (rc == ZX_ERR_SHOULD_WAIT)
                        break;
                    if (rc == ZX_ERR_PEER_CLOSED) {
                        slot_destroy(w, s);
                        break;
                    }
                    if (rc) {
                        if (nh)
                            zx_handle_close_many(hs, nh);
                        break;
                    }
                    process_message(w, s, bytes, hs, nh);
                }
            }
            for (int i = 0; i < INET_SLOTS_PER_KTHREAD; ++i)
                if (w->slots[i].ch_srv)
                    run_deferred(w, &w->slots[i]);
            for (int i = 0; i < INET_SLOTS_PER_KTHREAD; ++i)
                if (w->slots[i].ch_srv)
                    refresh_poll(&w->slots[i]);
        }

        zx_wait_item_t items[INET_SLOTS_PER_KTHREAD + 1];
        size_t n = 0;
        int64_t now = zx_clock_get_monotonic();
        int64_t next_wake = now + 20000000LL;
        for (int i = 0; i < INET_SLOTS_PER_KTHREAD; ++i) {
            struct islot *s = &w->slots[i];
            if (!s->ch_srv)
                continue;
            for (struct deferred *d = s->def_head; d; d = d->next)
                if (d->deadline < next_wake)
                    next_wake = d->deadline;
            items[n++] = (zx_wait_item_t){s->ch_srv,
                ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, 0};
        }
        items[n++] = (zx_wait_item_t){w->wake_ev, ZX_USER_SIGNAL_0, 0};
        if (next_wake < now)
            next_wake = now;
        zx_object_wait_many(items, n, n == 1 ? ZX_TIME_INFINITE : next_wake);
    }
}

static void *control_main(void *arg) {
    zx_handle_t ch = (zx_handle_t)(uintptr_t)arg;
    for (;;) {
        zx_signals_t seen = 0;
        int wrc = zx_object_wait_one(ch, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                                     ZX_TIME_INFINITE, &seen);
        if (wrc || !(seen & ZX_CHANNEL_READABLE))
            break;
        struct inet_ctrl_open req;
        memset(&req, 0, sizeof req);
        zx_handle_t hs[4] = {0};
        uint32_t bytes = 0, nh = 0;
        int rc = zx_channel_read(ch, 0, &req, hs, sizeof req, 4, &bytes, &nh);
        if (rc)
            break;
        int error = bytes == sizeof req && req.magic == INET_CTRL_MAGIC && nh == 1
                        ? inet_open_check(req.family, req.type, req.eff_caps)
                        : -INET_EINVAL;
        zx_handle_t ch_srv = nh ? hs[0] : 0;
        if (nh > 1)
            zx_handle_close_many(hs + 1, nh - 1);
        if (error) {
            if (ch_srv)
                zx_handle_close(ch_srv);
            struct inet_ctrl_reply bad = {req.txid, error};
            zx_channel_write(ch, 0, &bad, sizeof bad, NULL, 0);
            continue;
        }

        zx_handle_t ev_srv = 0, ev_client = 0;
        if (zx_event_create(0, &ev_srv) ||
            zx_handle_duplicate(ev_srv, ZX_RIGHT_SAME_RIGHTS, &ev_client)) {
            if (ev_srv)
                zx_handle_close(ev_srv);
            if (ev_client)
                zx_handle_close(ev_client);
            zx_handle_close(ch_srv);
            struct inet_ctrl_reply rep = {req.txid, -INET_ENOMEM};
            zx_channel_write(ch, 0, &rep, sizeof rep, NULL, 0);
            continue;
        }

        struct new_item *it = malloc(sizeof *it);
        struct iworker *chosen = NULL;
        if (it) {
            it->next = NULL;
            it->ch_srv = ch_srv;
            it->ev_srv = ev_srv;
            it->family = req.family;
            it->type = req.type;
            it->protocol = req.protocol;
            it->netns = req.netns;
            it->eff_caps = req.eff_caps;
            // Spread the common case across four workers. Keep the remaining
            // workers parked until capacity requires them.
            unsigned start = atomic_fetch_add(&rr_cursor, 1) % 4;
            for (unsigned i = 0; i < INET_KTHREADS; ++i) {
                struct iworker *w = &workers[(start + i) % INET_KTHREADS];
                if (!w->spawned)
                    continue;
                pthread_mutex_lock(&w->lock);
                if (w->count < INET_SLOTS_PER_KTHREAD) {
                    if (w->new_tail)
                        w->new_tail->next = it;
                    else
                        w->new_head = it;
                    w->new_tail = it;
                    ++w->count;
                    pthread_mutex_unlock(&w->lock);
                    chosen = w;
                    break;
                }
                pthread_mutex_unlock(&w->lock);
            }
        }
        struct inet_ctrl_reply reply = {req.txid, chosen ? 0 : -INET_EMFILE};
        zx_handle_t out_ev = 0;
        if (chosen) {
            zx_object_signal(chosen->wake_ev, 0, ZX_USER_SIGNAL_0);
            out_ev = ev_client;
        } else {
            free(it);
            zx_handle_close(ch_srv);
            zx_handle_close(ev_srv);
            zx_handle_close(ev_client);
        }
        zx_channel_write(ch, 0, &reply, sizeof reply,
                         out_ev ? &out_ev : NULL, out_ev ? 1 : 0);
    }
    zx_handle_close(ch);
    return NULL;
}

#include "ethernet.inc"

static int resolve_symbols(void) {
    void *core = dlopen("liblinux.so", RTLD_NOW | RTLD_LOCAL);
    if (!core)
        core = dlopen("liblinux.so", RTLD_NOW);
    if (!core)
        return -1;
    k.kernel_thread = dlsym(core, "kernel_thread");
    k.sock_create_kern = dlsym(core, "sock_create_kern");
    k.sock_alloc_file = dlsym(core, "sock_alloc_file");
    k.bind = dlsym(core, "kernel_bind");
    k.connect = dlsym(core, "kernel_connect");
    k.listen = dlsym(core, "kernel_listen");
    k.accept = dlsym(core, "kernel_accept");
    k.sendmsg = dlsym(core, "kernel_sendmsg");
    k.recvmsg = dlsym(core, "kernel_recvmsg");
    k.setsockopt = dlsym(core, "do_sock_setsockopt");
    k.getsockopt = dlsym(core, "do_sock_getsockopt");
    k.getsockname = dlsym(core, "kernel_getsockname");
    k.getpeername = dlsym(core, "kernel_getpeername");
    k.shutdown = dlsym(core, "kernel_sock_shutdown");
    k.fput = dlsym(core, "fput");
    k.rtnl_lock = dlsym(core, "rtnl_lock");
    k.rtnl_unlock = dlsym(core, "rtnl_unlock");
    k.dev_get_by_name = dlsym(core, "__dev_get_by_name");
    k.dev_open = dlsym(core, "dev_open");
    k.dev_ioctl = dlsym(core, "dev_ioctl");
    k.dev_ifconf = dlsym(core, "dev_ifconf");
    k.init_net = dlsym(core, "init_net");
    k.copy_net_ns = dlsym(core, "copy_net_ns");
    k.init_user_ns = dlsym(core, "init_user_ns");
    if (!k.kernel_thread || !k.sock_create_kern || !k.sock_alloc_file ||
        !k.bind || !k.connect || !k.listen || !k.accept || !k.sendmsg ||
        !k.recvmsg || !k.setsockopt || !k.getsockopt || !k.getsockname ||
        !k.getpeername || !k.shutdown || !k.fput || !k.rtnl_lock ||
        !k.rtnl_unlock || !k.dev_get_by_name || !k.dev_open || !k.dev_ioctl ||
        !k.dev_ifconf || !k.init_net)
        return -1;
    int rc = eth_start(core);
    if (rc)
        eth_trace("startup-failed", rc, 0, 0, 0);
    return 0;
}

#if FL_OBSERVE == 24
#include "inet-smoke.inc"
#endif

int fl_inet_server_start(zx_handle_t *ctrl_out) {
    if (!ctrl_out)
        return -INET_EINVAL;
    *ctrl_out = 0;
    if (resolve_symbols()) {
        static const char msg[] = "FL_INET_INIT symbol resolution failed\n";
        zx_debug_write(msg, sizeof msg - 1);
        return -INET_ENOSYS;
    }
    zx_handle_t pair[2] = {0};
    if (zx_channel_create(0, &pair[0], &pair[1]))
        return -INET_ENOMEM;
    for (int i = 0; i < INET_KTHREADS; ++i) {
        pthread_mutex_init(&workers[i].lock, NULL);
        if (zx_event_create(0, &workers[i].wake_ev)) {
            for (int j = 0; j < i; ++j)
                zx_handle_close(workers[j].wake_ev);
            zx_handle_close(pair[0]);
            zx_handle_close(pair[1]);
            return -INET_ENOMEM;
        }
    }
    unsigned spawned = 0;
    for (int i = 0; i < INET_KTHREADS; ++i) {
        int pid = k.kernel_thread(inet_kthread_main, &workers[i], "fl-inet", 0);
        if (pid > 0) {
            workers[i].spawned = 1;
            ++spawned;
        } else {
            static const char msg[] = "FL_INET_INIT kernel_thread failed\n";
            zx_debug_write(msg, sizeof msg - 1);
        }
    }
    if (!spawned) {
        for (int i = 0; i < INET_KTHREADS; ++i)
            zx_handle_close(workers[i].wake_ev);
        zx_handle_close(pair[0]);
        zx_handle_close(pair[1]);
        return -INET_EAGAIN;
    }
    pthread_t t;
    if (pthread_create(&t, NULL, control_main, (void *)(uintptr_t)pair[0])) {
        zx_handle_close(pair[0]);
        zx_handle_close(pair[1]);
        return -INET_EAGAIN;
    }
    pthread_detach(t);
#if FL_OBSERVE == 24
    for (int family = 2; family <= 10; family += 8)
        for (int type = 1; type <= 2; ++type)
            if (smoke_loop(pair[1], family, type)) {
                zx_handle_close(pair[1]);
                return -INET_EIO;
            }
    if (smoke_netlink(pair[1]) || smoke_dhcp(pair[1])) {
        zx_handle_close(pair[1]);
        return -INET_EIO;
    }
#endif
    *ctrl_out = pair[1];
    char line[96];
    int n = snprintf(line, sizeof line, "FL_INET_SERVER started kthreads=%u\n", spawned);
    size_t len = n > 0 && (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
    zx_debug_write(line, len);
    return 0;
}
