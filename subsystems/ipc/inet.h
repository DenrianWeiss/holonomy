#pragma once
#include <stddef.h>
#include <stdint.h>

// Linux IP, packet and netlink RPC protocol shared by the runner client, PID 1 hub
// relay, supervisor kthread server and host unit tests. Linux aarch64 errnos
// are used directly so host tests never pick up Darwin errno values.
enum {
    INET_MAGIC = 0x54454e49u,
    INET_HS_MAGIC = 0x48534e49u,
    INET_FORK_MAGIC = 0x494e4554u,
    INET_CTRL_MAGIC = 0x43494e49u,
    INET_HUB_OPEN = -75,
};

enum {
    INET_AF_INET = 2,
    INET_AF_INET6 = 10,
    INET_AF_NETLINK = 16,
    INET_AF_PACKET = 17,
};

enum {
    INET_KTHREADS = 32,
    INET_SLOTS_PER_KTHREAD = 60,
    INET_MAX_DEFER_PER_SLOT = 32,
    INET_INLINE_MAX = 16384,
    INET_CTRL_MAX = 8192,
    INET_ADDR_MAX = 128,
    INET_QBUF_SIZE = 65536,
    INET_RBUF_SIZE = 32768,
    INET_KREAD_MAX = (1UL << 20),
    INET_MAX_DATA = (16UL << 20),
    INET_UIO_MAXIOV = 1024,
};

#define INET_KTHREAD_TIMEOUT_NS (120LL * 1000000000LL)
#define INET_RPC_QUICK_TIMEOUT_NS (5LL * 1000000000LL)
#define INET_RPC_SLACK_NS (15LL * 1000000000LL)
#define INET_OPEN_TIMEOUT_NS (10LL * 1000000000LL)

// Linux aarch64 flags and errno values.
#define INET_O_NONBLOCK 0x800u
#define INET_SOCK_CLOEXEC 0x80000u
#define INET_O_CLOEXEC 0x80000u
#define INET_MSG_PEEK 2u
#define INET_MSG_OOB 1u
#define INET_MSG_TRUNC 32u
#define INET_MSG_DONTWAIT 0x40u
#define INET_MSG_NOSIGNAL 0x4000u
#define INET_MSG_CTRUNC 8u
#define INET_SOL_SOCKET 1
#define INET_SO_ERROR 4

enum {
    INET_EPERM = 1,
    INET_EINTR = 4,
    INET_EIO = 5,
    INET_EBADF = 9,
    INET_EAGAIN = 11,
    INET_ENOMEM = 12,
    INET_EFAULT = 14,
    INET_EINVAL = 22,
    INET_ENFILE = 23,
    INET_EMFILE = 24,
    INET_ENOTTY = 25,
    INET_EPIPE = 32,
    INET_ENOSYS = 38,
    INET_ESOCKTNOSUPPORT = 94,
    INET_EAFNOSUPPORT = 97,
    INET_ENOTCONN = 107,
    INET_ETIMEDOUT = 110,
    INET_EINPROGRESS = 115,
    INET_EMSGSIZE = 90,
};

// Opening via sock_create_kern must preserve the guest's Linux access
// checks. A netlink SOCK_RAW has no raw-IP privilege requirement.
#define INET_CAP_NET_RAW (1ULL << 13)
static inline int inet_open_check(int family, int type, uint64_t caps) {
    switch (family) {
    case INET_AF_INET:
    case INET_AF_INET6:
        if (type == 1 || type == 2)
            return 0;
        if (type != 3)
            return -INET_ESOCKTNOSUPPORT;
        break;
    case INET_AF_PACKET:
        if (type != 2 && type != 3)
            return -INET_ESOCKTNOSUPPORT;
        break;
    case INET_AF_NETLINK:
        return type == 2 || type == 3 ? 0 : -INET_ESOCKTNOSUPPORT;
    default:
        return -INET_EAFNOSUPPORT;
    }
    return (caps & INET_CAP_NET_RAW) ? 0 : -INET_EPERM;
}

// Linux arm64 sock_fprog. RPC payloads consist only of the instructions,
// never the struct or the nested pointer.
enum { INET_SO_ATTACH_FILTER = 26, INET_SO_ATTACH_REUSEPORT_CBPF = 51,
       INET_FILTER_INSN_SIZE = 8, INET_FILTER_MAX = 4096 };
struct inet_fprog {
    uint16_t count;
    uint16_t pad[3];
    uint64_t insns;
};
_Static_assert(sizeof(struct inet_fprog) == 16, "arm64 sock_fprog size");

static inline int inet_filter_option(int level, int name) {
    return level == INET_SOL_SOCKET &&
           (name == INET_SO_ATTACH_FILTER || name == INET_SO_ATTACH_REUSEPORT_CBPF);
}

// Native arm64 ifconf has an indirect buffer. Only its capacity and presence
// travel in the RPC header, with ifreq records returned as a flat byte array.
enum { INET_SIOCGIFCONF = 0x8912, INET_IFREQ_BYTES = 40,
       INET_IN6_IFREQ_BYTES = 24, INET_ARPREQ_BYTES = 68 };
struct inet_ifconf {
    int32_t len;
    uint32_t pad;
    uint64_t buffer;
};
_Static_assert(sizeof(struct inet_ifconf) == 16, "arm64 ifconf size");

// Zircon status codes (fixed syscall ABI values).
enum {
    INET_ZX_OK = 0,
    INET_ZX_ERR_NO_RESOURCES = -3,
    INET_ZX_ERR_NO_MEMORY = -4,
    INET_ZX_ERR_INVALID_ARGS = -10,
    INET_ZX_ERR_BAD_HANDLE = -11,
    INET_ZX_ERR_TIMED_OUT = -21,
    INET_ZX_ERR_SHOULD_WAIT = -22,
    INET_ZX_ERR_CANCELED = -23,
    INET_ZX_ERR_PEER_CLOSED = -24,
    INET_ZX_ERR_ACCESS_DENIED = -30,
};

enum {
    INET_OP_CLOSE = 1,
    INET_OP_BIND = 2,
    INET_OP_CONNECT = 3,
    INET_OP_LISTEN = 4,
    INET_OP_ACCEPT = 5,
    INET_OP_GETSOCKNAME = 6,
    INET_OP_GETPEERNAME = 7,
    INET_OP_SHUTDOWN = 8,
    INET_OP_SETSOCKOPT = 9,
    INET_OP_GETSOCKOPT = 10,
    INET_OP_SEND = 11,
    INET_OP_RECV = 12,
    INET_OP_IOCTL = 13,
    INET_OP_CLONE = 14,
};

// Requests ride zx_channel_call except INET_OP_CLOSE (one-way zx_channel_write
// with no reply). Requests carry 0 handles normally or 1 VMO handle when use_vmo
// is set. Replies are written back on the socket channel with matching txid.
struct inet_req {
    uint32_t txid;
    uint32_t magic;
    uint32_t op;
    uint32_t flags;
    int32_t nonblock;
    uint32_t addr_len;
    uint32_t ctrl_len;
    uint32_t data_len;
    uint32_t use_vmo;
    int32_t level;
    int32_t optname;
    uint32_t cmd;
    uint32_t aux;
    uint64_t timeout_ns;
    uint64_t eff_caps;
    unsigned char addr[INET_ADDR_MAX];
};

// data_len counts payload bytes in the reply tail when !used_vmo, otherwise
// bytes already written into the caller's VMO. result stays the exact kernel
// return value (so MSG_TRUNC lengths exceed the copied byte count).
struct inet_rep {
    uint32_t txid;
    uint32_t magic;
    int32_t result;
    uint32_t data_len;
    uint32_t ctrl_len;
    uint32_t addr_len;
    uint32_t msg_flags;
    int32_t out_len;
    unsigned char addr[INET_ADDR_MAX];
};

struct inet_open_hs {
    uint32_t magic;
    int32_t result;
};

struct inet_ctrl_open {
    uint32_t txid;
    uint32_t magic;
    int32_t family;
    int32_t type;
    int32_t protocol;
    int32_t open_flags;
    uint64_t eff_caps;
};

struct inet_ctrl_reply {
    uint32_t txid;
    int32_t status;
};

// Linux 6.6 arm64 kernel msghdr/iov_iter and kvec ABI.
struct k_msghdr {
    void *msg_name;
    int msg_namelen;
    int _pad;
    uint64_t msg_iter[5];
    void *msg_control;
    unsigned int control_flags, msg_flags;
    unsigned long msg_controllen;
    void *iocb, *ubuf, *sg_from_iter;
};

struct k_vec {
    void *iov_base;
    size_t iov_len;
};

_Static_assert(sizeof(struct k_msghdr) == 104, "linux arm64 msghdr size");
_Static_assert(offsetof(struct k_msghdr, msg_iter) == 16, "msghdr iter offset");
_Static_assert(offsetof(struct k_msghdr, msg_control) == 56, "msghdr control offset");
_Static_assert(offsetof(struct k_msghdr, msg_controllen) == 72, "msghdr controllen offset");
_Static_assert(offsetof(struct k_msghdr, msg_flags) == 68, "msghdr flags offset");
_Static_assert(sizeof(struct k_vec) == 16, "kvec size");

// liblinux socket/proto_ops layout offsets verified from guest.so.
#define INET_SOCK_OPS_OFF 32u
#define INET_OPS_POLL_OFF 64u
#define INET_OPS_IOCTL_OFF 72u

// zx_user_signal_t user bits 0..5 map to ZX_USER_SIGNAL_0..5 (1u << 24 .. 1u << 29).
#define INET_EV_SIGNAL_MASK 0x3f000000u

static inline uint32_t inet_poll_signal_bits(unsigned m) {
    uint32_t bits = 0;
    if (m & 0x41u) // EPOLLIN | EPOLLRDNORM
        bits |= 1u << 24;
    if (m & 0x104u) // EPOLLOUT | EPOLLWRNORM
        bits |= 1u << 25;
    if (m & 0x10u) // EPOLLHUP
        bits |= 1u << 26;
    if (m & 0x8u) // EPOLLERR
        bits |= 1u << 27;
    if (m & 0x2u) // EPOLLPRI
        bits |= 1u << 28;
    if (m & 0x2000u) // EPOLLRDHUP
        bits |= 1u << 29;
    return bits;
}

static inline int inet_req_inline_data_len(const struct inet_req *r) {
    if (r->op == INET_OP_IOCTL && r->cmd == INET_SIOCGIFCONF)
        return 0;
    if (r->use_vmo || (r->op != INET_OP_SEND && r->op != INET_OP_SETSOCKOPT &&
                       r->op != INET_OP_IOCTL))
        return 0;
    return (int)r->data_len;
}

static inline size_t inet_req_inline_bytes(const struct inet_req *r) {
    size_t ctrl = r->op == INET_OP_SEND ? r->ctrl_len : 0;
    size_t data = inet_req_inline_data_len(r);
    return ctrl + data;
}

static inline int inet_req_valid(const struct inet_req *r, uint32_t bytes,
                                 uint32_t nhandles) {
    if (r->magic != INET_MAGIC || r->op < INET_OP_CLOSE || r->op > INET_OP_CLONE)
        return 0;
    if (r->use_vmo > 1 || r->addr_len > INET_ADDR_MAX || r->ctrl_len > INET_CTRL_MAX ||
        r->data_len > INET_MAX_DATA)
        return 0;
    if (r->op == INET_OP_CLOSE)
        return !r->use_vmo && !r->addr_len && !r->ctrl_len && !r->data_len &&
               nhandles == 0 && bytes == sizeof *r;
    if (!r->txid || nhandles != (r->use_vmo ? 1u : 0u))
        return 0;
    if (r->use_vmo) {
        if (!r->data_len)
            return 0;
        if (r->op != INET_OP_SEND && r->op != INET_OP_SETSOCKOPT &&
            r->op != INET_OP_RECV && r->op != INET_OP_GETSOCKOPT &&
            !(r->op == INET_OP_IOCTL && r->cmd == INET_SIOCGIFCONF))
            return 0;
    } else if (r->data_len > INET_INLINE_MAX) {
        return 0;
    }
    return bytes == sizeof *r + inet_req_inline_bytes(r);
}

static inline int inet_rep_valid(const struct inet_rep *r, uint32_t bytes,
                                 int used_vmo) {
    if (r->magic != INET_MAGIC || r->data_len > INET_MAX_DATA ||
        r->ctrl_len > INET_CTRL_MAX || r->addr_len > INET_ADDR_MAX)
        return 0;
    size_t want = sizeof *r + (used_vmo ? 0u : r->data_len) + r->ctrl_len;
    return bytes == want;
}

static inline int64_t inet_wait_budget_ns(int nonblock, uint64_t timeout_ns) {
    if (nonblock)
        return 0;
    if (!timeout_ns)
        return INET_KTHREAD_TIMEOUT_NS;
    uint64_t cap = (uint64_t)(1LL << 60);
    return timeout_ns > cap ? (int64_t)cap : (int64_t)timeout_ns;
}

static inline int inet_timeout_errno(uint32_t op) {
    return op == INET_OP_CONNECT ? -INET_ETIMEDOUT : -INET_EAGAIN;
}

enum inet_action {
    INET_ACT_REPLY = 0,
    INET_ACT_DEFER = 1,
    INET_ACT_TIMEOUT = 2,
};

// rc is the nonblocking kernel attempt's result. For CONNECT, -EINPROGRESS is
// the pending state and connect_finished() supplies the final SO_ERROR result.
static inline int inet_defer_decide(uint32_t op, long rc, int nonblock,
                                    uint32_t data_len, int64_t deadline,
                                    int64_t now) {
    if (op == INET_OP_RECV && data_len == 0)
        return INET_ACT_REPLY;
    int pending = op == INET_OP_CONNECT ? rc == -INET_EINPROGRESS : rc == -INET_EAGAIN;
    if (!pending)
        return INET_ACT_REPLY;
    if (nonblock)
        return INET_ACT_REPLY;
    if (deadline && now >= deadline)
        return INET_ACT_TIMEOUT;
    return INET_ACT_DEFER;
}

static inline int inet_errno_from_zx(int zrc, int fallback) {
    switch (zrc) {
    case INET_ZX_OK: return 0;
    case INET_ZX_ERR_NO_MEMORY: return -INET_ENOMEM;
    case INET_ZX_ERR_NO_RESOURCES: return -INET_ENFILE;
    case INET_ZX_ERR_BAD_HANDLE: return -INET_EBADF;
    case INET_ZX_ERR_INVALID_ARGS: return -INET_EINVAL;
    case INET_ZX_ERR_ACCESS_DENIED: return -INET_EPERM;
    case INET_ZX_ERR_SHOULD_WAIT: return -INET_EAGAIN;
    case INET_ZX_ERR_TIMED_OUT: return -INET_EAGAIN;
    case INET_ZX_ERR_CANCELED: return -INET_EINTR;
    case INET_ZX_ERR_PEER_CLOSED: return -INET_ENOTCONN;
    default: return fallback;
    }
}

// Linux arm64 iovec with callback-based copy in/out so host tests exercise the
// exact pack/scatter implementation used by the runner.
struct inet_iov {
    uint64_t base, len;
};

typedef int (*inet_read_guest_fn)(void *dst, uint64_t src, size_t len, void *ctx);
typedef int (*inet_write_guest_fn)(uint64_t dst, const void *src, size_t len, void *ctx);

static inline int inet_iov_total(const struct inet_iov *iov, size_t count,
                                 size_t max_total, size_t *total_out) {
    if (count > INET_UIO_MAXIOV)
        return -INET_EINVAL;
    size_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        if (iov[i].len > SIZE_MAX)
            return -INET_EINVAL;
        size_t len = (size_t)iov[i].len;
        if (len && (!iov[i].base || iov[i].base > UINT64_MAX - len))
            return -INET_EFAULT;
        size_t room = max_total > total ? max_total - total : 0;
        total += len < room ? len : room;
    }
    *total_out = total;
    return 0;
}

static inline int inet_iov_pack(void *dst, const struct inet_iov *iov,
                                size_t count, size_t bytes,
                                inet_read_guest_fn rd, void *ctx) {
    unsigned char *out = dst;
    size_t done = 0;
    for (size_t i = 0; i < count && done < bytes; ++i) {
        size_t room = bytes - done;
        size_t len = iov[i].len < room ? (size_t)iov[i].len : room;
        if (!len)
            continue;
        if (!iov[i].base || iov[i].base > UINT64_MAX - len)
            return -INET_EFAULT;
        int rc = rd(out + done, iov[i].base, len, ctx);
        if (rc)
            return rc < 0 ? rc : -INET_EFAULT;
        done += len;
    }
    return 0;
}

static inline long inet_iov_scatter(const struct inet_iov *iov, size_t count,
                                    const void *src, size_t bytes,
                                    inet_write_guest_fn wr, void *ctx) {
    const unsigned char *in = src;
    size_t done = 0;
    for (size_t i = 0; i < count && done < bytes; ++i) {
        size_t room = bytes - done;
        size_t len = iov[i].len < room ? (size_t)iov[i].len : room;
        if (!len)
            continue;
        if (!iov[i].base || iov[i].base > UINT64_MAX - len)
            return done ? (long)done : -INET_EFAULT;
        int rc = wr(iov[i].base, in + done, len, ctx);
        if (rc)
            return done ? (long)done : (rc < 0 ? rc : -INET_EFAULT);
        done += len;
    }
    return (long)done;
}
