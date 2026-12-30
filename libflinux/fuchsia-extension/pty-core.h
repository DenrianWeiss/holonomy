// SPDX-License-Identifier: GPL-2.0-only
// Pure C11 PTY, N_TTY line discipline and devpts core. No Zircon or PAL headers.
// Locking uses a cross-process C11 atomic_flag inside each pair so a pair placed in
// a Zircon VMO can be shared by multiple supervisors. Callbacks run after the
// pair lock is released and must not reenter the same pair synchronously.
#pragma once

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Linux errno values (identical on ARM64 Linux regardless of host libc).
enum {
    PTY_EPERM = 1, PTY_ENOENT = 2, PTY_ESRCH = 3, PTY_EINTR = 4, PTY_EIO = 5,
    PTY_ENXIO = 6, PTY_E2BIG = 7, PTY_EBADF = 9, PTY_EAGAIN = 11,
    PTY_ENOMEM = 12, PTY_EACCES = 13, PTY_EFAULT = 14, PTY_EBUSY = 16,
    PTY_EEXIST = 17, PTY_ENODEV = 19, PTY_ENOTDIR = 20, PTY_EISDIR = 21,
    PTY_EINVAL = 22, PTY_EMFILE = 24, PTY_ENOTTY = 25, PTY_ENOSPC = 28,
    PTY_ESPIPE = 29, PTY_EROFS = 30, PTY_EPIPE = 32, PTY_ERANGE = 34,
    PTY_ENAMETOOLONG = 36, PTY_ENOSYS = 38, PTY_EOPNOTSUPP = 95
};

enum {
    PTY_SIDE_MASTER = 0,
    PTY_SIDE_SLAVE = 1
};

enum {
    PTY_MAX_PAIRS = 4096,
    PTY_N_TTY_BUF_SIZE = 4096,
    PTY_OUT_BUF_SIZE = 65536,
    PTY_OUT_BUF_MASK = PTY_OUT_BUF_SIZE - 1,
    PTY_N_TTY_MASK = PTY_N_TTY_BUF_SIZE - 1,
    PTY_NCCS = 19,
    PTY_NCC = 8,
    PTY_MAX_MOUNTS = 64,
    PTY_MAX_EXTRA_PAIRS = 512,
    PTY_PATH_LEN = 512,
    PTY_DEFAULT_MAX_INDICES = 4096
};

// Linux signal numbers (asm-generic / arm64).
enum {
    PTY_SIGHUP = 1, PTY_SIGINT = 2, PTY_SIGQUIT = 3, PTY_SIGTSTP = 20,
    PTY_SIGCONT = 19, PTY_SIGWINCH = 28
};

// Linux termios c_cc indices (asm-generic/termbits.h).
enum {
    PTY_VINTR = 0, PTY_VQUIT = 1, PTY_VERASE = 2, PTY_VKILL = 3, PTY_VEOF = 4,
    PTY_VTIME = 5, PTY_VMIN = 6, PTY_VSWTC = 7, PTY_VSTART = 8, PTY_VSTOP = 9,
    PTY_VSUSP = 10, PTY_VEOL = 11, PTY_VREPRINT = 12, PTY_VDISCARD = 13,
    PTY_VWERASE = 14, PTY_VLNEXT = 15, PTY_VEOL2 = 16
};

// c_iflag.
enum {
    PTY_IGNBRK = 0x001, PTY_BRKINT = 0x002, PTY_IGNPAR = 0x004,
    PTY_PARMRK = 0x008, PTY_INPCK = 0x010, PTY_ISTRIP = 0x020,
    PTY_INLCR = 0x040, PTY_IGNCR = 0x080, PTY_ICRNL = 0x100,
    PTY_IUCLC = 0x200, PTY_IXON = 0x400, PTY_IXANY = 0x800,
    PTY_IXOFF = 0x1000, PTY_IMAXBEL = 0x2000, PTY_IUTF8 = 0x4000
};
// c_oflag.
enum {
    PTY_OPOST = 0x01, PTY_OLCUC = 0x02, PTY_ONLCR = 0x04, PTY_OCRNL = 0x08,
    PTY_ONOCR = 0x10, PTY_ONLRET = 0x20, PTY_OFILL = 0x40, PTY_OFDEL = 0x80,
    PTY_NLDLY = 0x100, PTY_CRDLY = 0x600, PTY_TABDLY = 0x1800, PTY_XTABS = 0x1800
};
// c_cflag.
enum {
    PTY_B0 = 0x0000, PTY_B50 = 0x0001, PTY_B75 = 0x0002, PTY_B110 = 0x0003,
    PTY_B134 = 0x0004, PTY_B150 = 0x0005, PTY_B200 = 0x0006, PTY_B300 = 0x0007,
    PTY_B600 = 0x0008, PTY_B1200 = 0x0009, PTY_B1800 = 0x000a,
    PTY_B2400 = 0x000b, PTY_B4800 = 0x000c, PTY_B9600 = 0x000d,
    PTY_B19200 = 0x000e, PTY_B38400 = 0x000f, PTY_CBAUD = 0x100f,
    PTY_CBAUDEX = 0x1000, PTY_CS5 = 0x0000, PTY_CS6 = 0x0010,
    PTY_CS7 = 0x0020, PTY_CS8 = 0x0030, PTY_CSIZE = 0x0030,
    PTY_CSTOPB = 0x0040, PTY_CREAD = 0x0080, PTY_PARENB = 0x0100,
    PTY_PARODD = 0x0200, PTY_HUPCL = 0x0400, PTY_CLOCAL = 0x0800
};
// c_lflag.
enum {
    PTY_ISIG = 0x00001, PTY_ICANON = 0x00002, PTY_XCASE = 0x00004,
    PTY_ECHO = 0x00008, PTY_ECHOE = 0x00010, PTY_ECHOK = 0x00020,
    PTY_ECHONL = 0x00040, PTY_NOFLSH = 0x00080, PTY_TOSTOP = 0x00100,
    PTY_ECHOCTL = 0x00200, PTY_ECHOPRT = 0x00400, PTY_ECHOKE = 0x00800,
    PTY_FLUSHO = 0x01000, PTY_PENDIN = 0x04000, PTY_IEXTEN = 0x08000,
    PTY_EXTPROC = 0x10000
};
// termios action / TCXONC / TCFLSH arguments.
enum {
    PTY_TCSANOW = 0, PTY_TCSADRAIN = 1, PTY_TCSAFLUSH = 2,
    PTY_TCOOFF = 0, PTY_TCOON = 1, PTY_TCIOFF = 2, PTY_TCION = 3,
    PTY_TCIFLUSH = 0, PTY_TCOFLUSH = 1, PTY_TCIOFLUSH = 2
};
// Line discipline numbers.
enum { PTY_N_TTY = 0 };

// Linux poll masks.
enum {
    PTY_POLLIN = 0x001, PTY_POLLPRI = 0x002, PTY_POLLOUT = 0x004,
    PTY_POLLERR = 0x008, PTY_POLLHUP = 0x010, PTY_POLLNVAL = 0x020,
    PTY_POLLRDNORM = 0x040, PTY_POLLWRNORM = 0x100, PTY_POLLRDHUP = 0x2000
};
// TIOCPKT packet status bits.
enum {
    PTY_TIOCPKT_DATA = 0, PTY_TIOCPKT_FLUSHREAD = 1, PTY_TIOCPKT_FLUSHWRITE = 2,
    PTY_TIOCPKT_STOP = 4, PTY_TIOCPKT_START = 8, PTY_TIOCPKT_NOSTOP = 16,
    PTY_TIOCPKT_DOSTOP = 32, PTY_TIOCPKT_IOCTL = 64
};

// Linux asm-generic ioctl numbers (ARM64).
#define PTY_IOC_TCGETS 0x5401UL
#define PTY_IOC_TCSETS 0x5402UL
#define PTY_IOC_TCSETSW 0x5403UL
#define PTY_IOC_TCSETSF 0x5404UL
#define PTY_IOC_TCGETA 0x5405UL
#define PTY_IOC_TCSETA 0x5406UL
#define PTY_IOC_TCSETAW 0x5407UL
#define PTY_IOC_TCSETAF 0x5408UL
#define PTY_IOC_TCSBRK 0x5409UL
#define PTY_IOC_TCXONC 0x540aUL
#define PTY_IOC_TCFLSH 0x540bUL
#define PTY_IOC_TIOCEXCL 0x540cUL
#define PTY_IOC_TIOCNXCL 0x540dUL
#define PTY_IOC_TIOCSCTTY 0x540eUL
#define PTY_IOC_TIOCGPGRP 0x540fUL
#define PTY_IOC_TIOCSPGRP 0x5410UL
#define PTY_IOC_TIOCOUTQ 0x5411UL
#define PTY_IOC_TIOCSTI 0x5412UL
#define PTY_IOC_TIOCGWINSZ 0x5413UL
#define PTY_IOC_TIOCSWINSZ 0x5414UL
#define PTY_IOC_TIOCMGET 0x5415UL
#define PTY_IOC_TIOCMBIS 0x5416UL
#define PTY_IOC_TIOCMBIC 0x5417UL
#define PTY_IOC_TIOCMSET 0x5418UL
#define PTY_IOC_TIOCGSOFTCAR 0x5419UL
#define PTY_IOC_TIOCSSOFTCAR 0x541aUL
#define PTY_IOC_FIONREAD 0x541bUL
#define PTY_IOC_TIOCINQ 0x541bUL
#define PTY_IOC_TIOCLINUX 0x541cUL
#define PTY_IOC_TIOCCONS 0x541dUL
#define PTY_IOC_TIOCPKT 0x5420UL
#define PTY_IOC_FIONBIO 0x5421UL
#define PTY_IOC_FIOASYNC 0x5452UL
#define PTY_IOC_TIOCNOTTY 0x5422UL
#define PTY_IOC_TIOCSETD 0x5423UL
#define PTY_IOC_TIOCGETD 0x5424UL
#define PTY_IOC_TCSBRKP 0x5425UL
#define PTY_IOC_TIOCSBRK 0x5427UL
#define PTY_IOC_TIOCCBRK 0x5428UL
#define PTY_IOC_TIOCGSID 0x5429UL
#define PTY_IOC_TCGETS2 0x802c542aUL
#define PTY_IOC_TCSETS2 0x402c542bUL
#define PTY_IOC_TCSETSW2 0x402c542cUL
#define PTY_IOC_TCSETSF2 0x402c542dUL
#define PTY_IOC_TIOCGPTN 0x80045430UL
#define PTY_IOC_TIOCSPTLCK 0x40045431UL
#define PTY_IOC_TIOCSIG 0x40045436UL
#define PTY_IOC_TIOCVHANGUP 0x5437UL
#define PTY_IOC_TIOCGPKT 0x80045438UL
#define PTY_IOC_TIOCGPTLCK 0x80045439UL
#define PTY_IOC_TIOCGEXCL 0x80045440UL
#define PTY_IOC_TIOCGPTPEER 0x5441UL
#define PTY_IOC_FIONCLEX 0x5450UL
#define PTY_IOC_FIOCLEX 0x5451UL

// UAPI linux magic numbers and device numbers.
#define PTY_DEVPTS_SUPER_MAGIC 0x1cd1UL
#define PTY_TTYAUX_MAJOR 5u
#define PTY_PTMX_MINOR 2u
#define PTY_UNIX98_PTY_SLAVE_MAJOR 136u

// Linux arm64 UAPI structures.
struct pty_termios {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[PTY_NCCS];
};
struct pty_termios2 {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[PTY_NCCS];
    uint32_t c_ispeed, c_ospeed;
};
struct pty_termio {
    uint16_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[PTY_NCC];
};
struct pty_winsize {
    uint16_t ws_row, ws_col, ws_xpixel, ws_ypixel;
};
_Static_assert(sizeof(struct pty_termios) == 36, "arm64 termios ABI");
_Static_assert(sizeof(struct pty_termios2) == 44, "arm64 termios2 ABI");
_Static_assert(sizeof(struct pty_termio) == 18, "arm64 termio ABI");
_Static_assert(sizeof(struct pty_winsize) == 8, "arm64 winsize ABI");

static inline uint64_t pty_makedev(unsigned major, unsigned minor) {
    return ((uint64_t)(major & 0xfffu) << 8) | (minor & 0xffu) |
           ((uint64_t)(minor & ~0xffu) << 12);
}
static inline uint64_t pty_slave_rdev(unsigned index) {
    return pty_makedev(PTY_UNIX98_PTY_SLAVE_MAJOR, index);
}
static inline uint64_t pty_ptmx_rdev(void) {
    return pty_makedev(PTY_TTYAUX_MAJOR, PTY_PTMX_MINOR);
}

// Input ring byte flags. Boundary flags mark canonical input packets.
#define PTY_IN_EOL 0x01u   // boundary byte included in canonical read
#define PTY_IN_EOF 0x02u   // EOF boundary byte (byte value 0, skipped in read)

// Shared pair state: self-contained POD + C11 atomics, suitable for a VMO.
struct pty_pair {
    atomic_flag lock;
    uint32_t magic, used, external;
    uint32_t index, generation, instance_id;
    int master_refs, slave_refs, active_calls;
    int slave_ever_opened, master_closed, slave_hungup, slave_closed;
    int node_visible, locked, excl;
    int pktmode;
    uint8_t pktstatus, lnext, erasing, ix_stopped, tco_stopped, ixoff_sent;
    uint32_t column, canon_column;
    struct pty_termios tios;
    uint32_t ispeed, ospeed;
    struct pty_winsize ws;
    int session_sid, fg_pgid, last_sig;
    unsigned mode, uid, gid;
    uint32_t in_head, in_tail, in_count, canon_lines, line_len;
    uint32_t out_head, out_tail, out_count;
    _Atomic uint32_t ready_seq;
    _Atomic uint32_t ready_bits[2];
    uint8_t in_buf[PTY_N_TTY_BUF_SIZE];
    uint8_t in_flag[PTY_N_TTY_BUF_SIZE];
    uint8_t out_buf[PTY_OUT_BUF_SIZE];
};

#define PTY_PAIR_VMO_BYTES ((sizeof(struct pty_pair) + 4095u) & ~4095u)

struct pty_handle {
    struct pty_pair *pair;
    uint32_t generation;
    int side; // PTY_SIDE_MASTER or PTY_SIDE_SLAVE
};

typedef enum {
    PTY_PATH_NONE = 0,
    PTY_PATH_PTMX_DEV = 1,     // standalone /dev/ptmx char node
    PTY_PATH_DIR = 2,          // devpts mount root directory
    PTY_PATH_PTMX_IN_FS = 3,   // <devpts-root>/ptmx
    PTY_PATH_SLAVE = 4         // <devpts-root>/<N>
} pty_path_kind_t;

struct pty_devpts_mount {
    unsigned used;
    char target[PTY_PATH_LEN];
    unsigned mode, ptmxmode, uid, gid, setuid, setgid, newinstance, instance_id;
    unsigned long flags;
    int max_pairs;
};

struct pty_node_info {
    unsigned index, mode, uid, gid, instance_id;
    uint32_t generation;
    uint64_t rdev, ino;
    struct pty_pair *pair;
};

typedef uint64_t (*pty_now_fn)(void *ctx);
// Called outside pair lock. timeout_ns: UINT64_MAX = infinite, otherwise relative ns.
// Return 0 on wake/timeout, negative -PTY_EINTR or -PTY_EBADF to abort I/O.
typedef int (*pty_wait_fn)(void *ctx, uint64_t timeout_ns, int side, int for_write);

struct pty_core_ops {
    void (*notify)(void *ctx, struct pty_pair *pair); // outside pair lock
    void (*signal_pgrp)(void *ctx, int pgid, int sig); // outside pair lock
    uint64_t (*now_ns)(void *ctx);
};

struct pty_caller {
    int pid, pgid, sid, capable;
};

struct pty_ioctl_arg {
    struct pty_termios tios;
    struct pty_termios2 tios2;
    struct pty_termio termio;
    struct pty_winsize ws;
    int val;
    unsigned int uval;
    int pgrp, sid;
};

struct pty_core {
    atomic_flag table_lock;
    struct pty_pair *slots[PTY_MAX_PAIRS];
    struct pty_pair *extra[PTY_MAX_EXTRA_PAIRS];
    uint32_t next_gen, next_instance_id, next_push;
    struct pty_core_ops ops;
    void *cb_ctx;
    struct pty_devpts_mount mounts[PTY_MAX_MOUNTS];
    struct pty_devpts_mount default_mount;
    unsigned mount_count;
};

void pty_core_init(struct pty_core *core, const struct pty_core_ops *ops, void *cb_ctx);

// Pair allocation / open / close. Master is initially locked (TIOCSPTLCK unlocks).
// external_mem: NULL for core-heap pair (freed automatically on final close), or
// pointer to zeroed VMO mapping of at least PTY_PAIR_VMO_BYTES.
int pty_core_create_pair(struct pty_core *core, void *external_mem,
                         unsigned instance_id, unsigned mode, unsigned uid, unsigned gid,
                         struct pty_handle *master_out);
// Attach an existing shared pair mapping into this core's local /dev/pts lookup tables.
int pty_core_attach_pair(struct pty_core *core, struct pty_pair *pair, uint32_t generation);
void pty_core_detach_pair(struct pty_core *core, struct pty_pair *pair);

int pty_core_open_slave_index(struct pty_core *core, unsigned index, unsigned instance_id,
                              struct pty_handle *slave_out);
int pty_core_open_slave_pair(struct pty_core *core, struct pty_pair *pair, uint32_t generation,
                             struct pty_handle *slave_out);
// Fork / SCM_RIGHTS description reference inheritance (bypasses lock/excl open checks).
int pty_core_inherit_ref(struct pty_core *core, const struct pty_handle *src,
                         struct pty_handle *out);
// Decrement open description reference. Idempotence is managed by caller open state.
int pty_core_close(struct pty_core *core, struct pty_handle *h);
int pty_core_close_session(struct pty_core *core, struct pty_handle *h, int *released_sid);

// Path lookup and devpts mounts.
int pty_core_path_lookup(struct pty_core *core, const char *path,
                         int *kind_out, unsigned *index_out,
                         struct pty_devpts_mount *mount_out);
int pty_core_mount_devpts(struct pty_core *core, const char *target,
                          unsigned long flags, const char *options);
int pty_core_umount_devpts(struct pty_core *core, const char *target);
int pty_core_is_devpts_mount(const struct pty_core *core, const char *target);
int pty_core_slave_info(struct pty_core *core, unsigned index, unsigned instance_id,
                        struct pty_node_info *out);
// Sorted visible slave indices for a devpts instance. Returns entry count.
int pty_core_list_indices(struct pty_core *core, unsigned instance_id,
                          unsigned *out_indices, unsigned cap);

// Nonblocking / blocking read and write. dst/src are host kernel buffers.
long pty_core_read(struct pty_core *core, const struct pty_handle *h, void *dst, size_t count,
                   int nonblock, pty_now_fn now_fn, void *now_ctx,
                   pty_wait_fn wait_fn, void *wait_ctx);
long pty_core_write(struct pty_core *core, const struct pty_handle *h, const void *src, size_t count,
                    int nonblock, pty_now_fn now_fn, void *now_ctx,
                    pty_wait_fn wait_fn, void *wait_ctx);

// Poll bits (Linux PTY_POLL*), FIONREAD queries.
unsigned pty_core_poll(const struct pty_handle *h);
int pty_core_inq(const struct pty_handle *h);

long pty_core_ioctl(struct pty_core *core, const struct pty_handle *h, unsigned long cmd,
                    struct pty_ioctl_arg *arg, const struct pty_caller *caller);
int pty_core_set_session(struct pty_core *core, const struct pty_handle *h, int sid, int pgrp);
void pty_core_set_pktstatus(struct pty_core *core, const struct pty_handle *h, unsigned bits);
void pty_core_hangup(struct pty_core *core, const struct pty_handle *h);

// Default termios helper (Linux pty.c slave init_termios).
void pty_default_termios(struct pty_termios *t);

#ifdef __cplusplus
}
#endif
