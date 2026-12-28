// SPDX-License-Identifier: GPL-2.0-only
// tracefs, debugfs and pstorefs virtual superblocks.
// Inode/dentry model follows Starnix SimpleDirectory/SimpleFileNode and liblinux
// kernfs-style inode state; synchronization and persistence use Zircon objects
// (zx_vmo for pstore records, zx_event signals for trace_pipe readiness).
#include <inttypes.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __Fuchsia__
#include <zircon/rights.h>
#include <zircon/syscalls.h>
#endif

enum dp_errno {
    DP_ENOSYS = 38,
    DP_EPERM = 1,
    DP_ENOENT = 2,
    DP_EIO = 5,
    DP_EBADF = 9,
    DP_EAGAIN = 11,
    DP_ENOMEM = 12,
    DP_EACCES = 13,
    DP_EFAULT = 14,
    DP_EBUSY = 16,
    DP_EEXIST = 17,
    DP_ENOTDIR = 20,
    DP_EISDIR = 21,
    DP_EINVAL = 22,
    DP_EMFILE = 24,
    DP_ENOTTY = 25,
    DP_ENOSPC = 28,
    DP_ESPIPE = 29,
    DP_EROFS = 30,
    DP_ENAMETOOLONG = 36,
    DP_ENOTEMPTY = 39,
    DP_EOPNOTSUPP = 95,
};

enum dp_fs_kind {
    DP_FS_NONE = 0,
    DP_FS_TRACE = 1,
    DP_FS_DEBUG = 2,
    DP_FS_PSTORE = 3,
};

enum dp_node_kind {
    DP_N_NONE = 0,
    DP_N_DIR,
    DP_N_TRACE,
    DP_N_PERCPU_TRACE,
    DP_N_TRACE_PIPE,
    DP_N_TRACE_MARKER,
    DP_N_TRACE_ON,
    DP_N_CUR_TRACER,
    DP_N_AVAIL_TRACERS,
    DP_N_BUF_SIZE,
    DP_N_PERCPU_BUF_SIZE,
    DP_N_CLOCK,
    DP_N_AVAIL_EVENTS,
    DP_N_SET_EVENT,
    DP_N_TEXT,
    DP_N_SNAPSHOT,
    DP_N_PERCPU_SNAPSHOT,
    DP_N_SAVED_CMDLINES,
    DP_N_SAVED_CMDLINES_SIZE,
    DP_N_AVAIL_FILTER_FUNCS,
    DP_N_KPROBE_EVENTS,
    DP_N_UPROBE_EVENTS,
    DP_N_OPT_BOOL,
    DP_N_EVENT_ENABLE,
    DP_N_EVENT_ID,
    DP_N_EVENT_FORMAT,
    DP_N_HEADER_PAGE,
    DP_N_FILTER,
    DP_N_PS_DIR,
    DP_N_PS_FILE,
};

#define DP_O_ACCMODE 3u
#define DP_O_WRONLY 1u
#define DP_O_RDWR 2u
#define DP_O_CREAT 0x40u
#define DP_O_EXCL 0x80u
#define DP_O_TRUNC 0x200u
#define DP_O_NONBLOCK 0x800u
#define DP_O_DIRECTORY 0x10000u
#define DP_O_PATH 0x200000u
#define DP_O_CLOEXEC 0x80000u
#define DP_O_TMPFILE 0x410000u

#define DP_M_RDONLY 1UL
#define DP_MOUNT_FLAGS_OK (1UL | 2UL | 4UL | 8UL | 16UL | 32UL | 1024UL | 2048UL | 32768UL | 0x200000UL)

#define DP_TRACEFS_MAGIC 0x74726163u
#define DP_DEBUGFS_MAGIC 0x64626720u
#define DP_PSTOREFS_MAGIC 0x6165676Cu

#define DP_MAX_MOUNTS 64u
#define DP_MAX_INODES 32768u
#define DP_TRACE_MAX_LINES 32768u
#define DP_TRACE_MAX_BYTES (32u * 1024u * 1024u)
#define DP_TRACE_MIN_BUDGET 8192u
#define DP_TRACE_DEFAULT_KB 1024u
#define DP_MAX_BUFFER_KB 32768u

#define DP_PS_VMO_SIZE (512u * 1024u)
#define DP_PS_RING_OFF 0x10000u
#define DP_PS_RING_SIZE 65536u
#define DP_PS_DATA_OFF 0x20000u
#define DP_PS_REC_DATA_SIZE 16384u
#define DP_PS_MAX_RECS 24u
#define DP_PS_MAGIC 0x44505331u

struct dp_inode {
    uint32_t ino;
    uint32_t kind;
    uint32_t mode;
    uint32_t uid, gid;
    uint32_t ino_parent;
    int fs;
    int active;
    int state_written;
    int64_t val;
    char name[96];
    uint32_t text_off, text_size;
};

struct dp_mount {
    int active;
    int fs;
    char target[512];
    unsigned long flags;
};

struct dp_open {
    struct file node;
    uint32_t ino;
    uint32_t kind;
    uint32_t mode, uid, gid;
    int fs;
    char *snap;
    size_t snap_len;
    char path[512];
};

struct dp_ps_rec {
    uint64_t ino;
    uint64_t size;
    uint32_t mode, uid, gid;
    uint32_t used;
    uint32_t is_console;
    char name[64];
};

struct dp_ps_header {
    uint64_t magic;
    uint64_t version;
    uint64_t console_written;
    uint64_t next_ino;
    uint32_t root_mode, root_uid, root_gid;
    struct dp_ps_rec recs[DP_PS_MAX_RECS];
};
_Static_assert(sizeof(struct dp_ps_header) <= 4096, "pstore header fits header page");

int debug_pseudo_node_is(const struct file *file);
long debug_pseudo_path(const char *path, long nr, uint64_t *x);
long debug_pseudo_fd(const struct file *file, int fd, long nr, uint64_t *x);
void debug_pseudo_close(int fd, const struct file *file);
int debug_pseudo_mount(const char *type, const char *target, unsigned long flags, const char *options);
int debug_pseudo_is_mount(const char *path);
unsigned debug_pseudo_statfs_magic(const char *path);
int debug_pseudo_chmod_chown(const char *path, long nr, uint64_t *x);
void pstore_console_append(const char *data, size_t len);

static const unsigned char dp_marker;
static atomic_flag dp_ps_lock = ATOMIC_FLAG_INIT;
static atomic_flag dp_trace_lock = ATOMIC_FLAG_INIT;
static zx_handle_t dp_pstore_vmo;
static struct dp_ps_header dp_ps_scratch;
static const char dp_ps_zeros[4096];

#include "debug-shared.inc"

static const char *const dp_clock_names[] = {"local", "global", "counter", "uptime", "perf", "boot"};

static const char *const dp_seed_groups[] = {
    "binder", "block", "cgroup", "checkpoint", "clk", "compaction", "cpufreq_interactive", "cpuhp",
    "dma_fence", "erofs", "ext4", "f2fs", "fence", "filelock", "filemap", "ftrace",
    "gpio", "hmdfs", "hmfs", "i2c", "ipi", "irq", "kmem", "lowmemorykiller",
    "memory_bus", "mm", "mm_event", "mmc", "net", "oom", "pagemap", "power",
    "power_kernel", "preemptirq", "printk", "raw_syscalls", "rcu", "regulator", "sched", "signal",
    "smbus", "sunrpc", "sync", "syscalls", "task", "thermal", "thermal_power_allocator", "timer",
    "ufs", "v4l2", "vmscan", "workqueue", "writeback", "xacct", "zbinder",
};

static const char *const dp_seed_events[] = {
    "binder/binder_lock", "binder/binder_locked", "binder/binder_set_priority",
    "binder/binder_transaction", "binder/binder_transaction_alloc_buf",
    "binder/binder_transaction_received", "binder/binder_unlock",
    "block/block_bio_remap", "block/block_rq_complete", "block/block_rq_insert",
    "block/block_rq_issue", "block/decrypt_endio_entry", "block/decrypt_endio_exit",
    "checkpoint/checkpoint_revoked", "checkpoint/vfs_snapshot_dump_monitor",
    "clk/clk_disable", "clk/clk_disable_complete", "clk/clk_enable", "clk/clk_enable_complete",
    "clk/clk_set_rate", "clk/clk_set_rate_complete",
    "erofs/erofs_getattr_enter", "erofs/erofs_getattr_exit", "erofs/erofs_listxattr_enter",
    "erofs/erofs_listxattr_exit", "erofs/erofs_lookup_end", "erofs/erofs_lookup_start",
    "erofs/erofs_raw_access_readpages_end", "erofs/erofs_raw_access_readpages_start",
    "erofs/erofs_read_enter", "erofs/erofs_read_exit", "erofs/erofs_read_iter_enter",
    "erofs/erofs_read_iter_exit", "erofs/erofs_read_raw_page_end", "erofs/erofs_read_raw_page_start",
    "erofs/erofs_readdir", "erofs/erofs_readpage", "erofs/erofs_readpages",
    "erofs/z_erofs_vle_normalaccess_readpage_end", "erofs/z_erofs_vle_normalaccess_readpage_start",
    "erofs/z_erofs_vle_normalaccess_readpages_end", "erofs/z_erofs_vle_normalaccess_readpages_start",
    "ext4/ext4_da_write_begin", "ext4/ext4_da_write_end", "ext4/ext4_sync_file_enter",
    "ext4/ext4_sync_file_exit", "f2fs/f2fs_readpage", "f2fs/f2fs_readpages",
    "f2fs/f2fs_sync_file_enter", "f2fs/f2fs_sync_file_exit", "f2fs/f2fs_sync_fs",
    "f2fs/f2fs_write_begin", "f2fs/f2fs_write_end",
    "filemap/mm_filemap_add_to_page_cache", "filemap/mm_filemap_delete_from_page_cache",
    "ftrace/print", "hmdfs/hmdfs_syncfs_enter", "hmdfs/hmdfs_syncfs_exit",
    "hmfs/hmfs_bread", "hmfs/hmfs_bread_async", "hmfs/hmfs_direct_IO_enter",
    "hmfs/hmfs_direct_IO_exit", "hmfs/hmfs_do_write_data_page", "hmfs/hmfs_fscache_end_pages_io",
    "hmfs/hmfs_mmap_enter", "hmfs/hmfs_mmap_exit", "hmfs/hmfs_read_enter", "hmfs/hmfs_read_exit",
    "hmfs/hmfs_read_iter_enter", "hmfs/hmfs_read_iter_exit", "hmfs/hmfs_readpage",
    "hmfs/hmfs_readpages", "hmfs/hmfs_submit_buffers_write", "hmfs/hmfs_submit_read_io",
    "hmfs/hmfs_submit_write_io", "hmfs/hmfs_sync", "hmfs/hmfs_sync_exit",
    "hmfs/hmfs_sync_file_enter", "hmfs/hmfs_sync_file_exit", "hmfs/hmfs_write_enter",
    "hmfs/hmfs_write_exit", "hmfs/hmfs_write_iter_enter", "hmfs/hmfs_write_iter_exit",
    "hmfs/hmfs_writepage", "hmfs/hmfs_writepages", "hmfs/hmfs_writepages_end_io",
    "i2c/i2c_read", "i2c/i2c_reply", "i2c/i2c_result", "i2c/i2c_write",
    "i2c/smbus_read", "i2c/smbus_reply", "i2c/smbus_result", "i2c/smbus_write",
    "irq/irq_handler_entry", "irq/irq_handler_exit", "irq/softirq_entry", "irq/softirq_exit",
    "irq/softirq_raise", "kmem/ion_heap_grow", "kmem/ion_heap_shrink", "kmem/rss_stat",
    "lowmemorykiller/lowmemory_kill", "mm_event/mm_event_record", "oom/oom_score_adj_update",
    "power/clock_disable", "power/clock_enable", "power/clock_set_rate", "power/cpu_frequency",
    "power/cpu_frequency_limits", "power/cpu_idle", "power/gpu_frequency", "power/suspend_resume",
    "power_kernel/clock_set_rate", "power_kernel/cpu_frequency",
    "power_kernel/cpu_frequency_limits", "power_kernel/cpu_idle",
    "preemptirq/irq_disable", "preemptirq/irq_enable", "preemptirq/preempt_disable",
    "preemptirq/preempt_enable", "sched/sched_blocked_reason", "sched/sched_pi_setprio",
    "sched/sched_process_exit", "sched/sched_switch", "sched/sched_switch_lite",
    "sched/sched_wakeup", "sched/sched_wakeup_lite", "sched/sched_wakeup_new", "sched/sched_waking",
    "signal/signal_deliver", "signal/signal_generate",
    "smbus/smbus_read", "smbus/smbus_reply", "smbus/smbus_result", "smbus/smbus_write",
    "task/task_newtask", "task/task_rename",
    "vmscan/mm_vmscan_direct_reclaim_begin", "vmscan/mm_vmscan_direct_reclaim_end",
    "vmscan/mm_vmscan_kswapd_sleep", "vmscan/mm_vmscan_kswapd_wake",
    "workqueue/workqueue_execute_end", "workqueue/workqueue_execute_start",
    "xacct/tracing_mark_write",
};

static const char dp_header_page_text[] =
    "\tfield: u64 timestamp;\toffset:0;\tsize:8;\tsigned:0\n"
    "\tfield: local_t commit;\toffset:8;\tsize:8;\tsigned:1\n"
    "\tfield: int overwrite;\toffset:8;\tsize:1;\tsigned:1\n"
    "\tfield: char data;\toffset:16;\tsize:4080;\tsigned:0\n";

static const char dp_filter_funcs_text[] =
    "do_sys_openat2\nvfs_read\nvfs_write\ndo_fork\n__arm64_sys_read\n__arm64_sys_write\n"
    "el0_svc_common\nschedule\nscheduler_ipi\nmmput\nzap_pte_range\nhandle_mm_fault\n";

static void dp_lock(atomic_flag *f) {
    while (atomic_flag_test_and_set_explicit(f, memory_order_acquire))
        ;
}
static void dp_unlock(atomic_flag *f) {
    atomic_flag_clear_explicit(f, memory_order_release);
}

static char *dp_strndup0(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1);
    if (!p)
        return NULL;
    if (n)
        memcpy(p, s, n);
    p[n] = 0;
    return p;
}

static int dp_below_n(const char *path, const char *root, size_t rlen) {
    if (!rlen)
        return 0;
    if (rlen > 1 && root[rlen - 1] == '/')
        return strncmp(path, root, rlen - 1) == 0 && (path[rlen - 1] == 0 || path[rlen - 1] == '/');
    return strncmp(path, root, rlen) == 0 && (!path[rlen] || path[rlen] == '/');
}

static const char *dp_text(const struct dp_inode *in) {
    return in->text_size ? dp_state->text + in->text_off : NULL;
}

// Text is packed into a bounded pool. Edits reclaim the previous contents
// immediately and update offsets under the superblock lock.
static int dp_set_text(struct dp_inode *in, const char *s, size_t n, int append) {
    if (n > (1u << 20))
        return -DP_EINVAL;
    size_t keep = append && in->text_size ? in->text_size - 1 : 0;
    size_t size = keep + n + 1;
    size_t at = in->text_size ? in->text_off : dp_state->text_used;
    size_t tail = at + in->text_size;
    if (size > DP_TEXT_CAPACITY - (dp_state->text_used - in->text_size))
        return -DP_ENOSPC;
    if (tail != dp_state->text_used && size != in->text_size) {
        memmove(dp_state->text + at + size, dp_state->text + tail, dp_state->text_used - tail);
        for (size_t i = 0; i < dp_inode_count; ++i) {
            struct dp_inode *other = &dp_inodes[i];
            if (other->text_size && other->text_off >= tail)
                other->text_off = other->text_off - in->text_size + size;
        }
    }
    if (n)
        memcpy(dp_state->text + at + keep, s, n);
    dp_state->text[at + size - 1] = 0;
    dp_state->text_used = dp_state->text_used - in->text_size + size;
    in->text_off = at;
    in->text_size = size;
    return 0;
}

static struct dp_inode *dp_find_child(uint32_t parent_ino, const char *name) {
    for (size_t i = 0; i < dp_inode_count; ++i)
        if (dp_inodes[i].active && dp_inodes[i].ino_parent == parent_ino &&
            !strcmp(dp_inodes[i].name, name))
            return &dp_inodes[i];
    return NULL;
}

static struct dp_inode *dp_new_inode(int fs, uint32_t kind, uint32_t parent_ino,
                                     const char *name, uint32_t mode, int64_t val,
                                     const char *init_text) {
    size_t nl = strlen(name);
    if (nl >= sizeof dp_inodes[0].name || dp_inode_count >= DP_MAX_INODES)
        return NULL;
    struct dp_inode *in = &dp_inodes[dp_inode_count];
    if (init_text && dp_set_text(in, init_text, strlen(init_text), 0))
        return NULL;
    in->ino = 0x10000u + dp_inode_count;
    in->kind = kind;
    in->mode = mode;
    in->ino_parent = parent_ino;
    in->fs = fs;
    in->active = 1;
    in->val = val;
    memcpy(in->name, name, nl + 1);
    ++dp_inode_count;
    return in;
}

static struct dp_inode *dp_find_or_make(int fs, uint32_t kind, uint32_t parent_ino,
                                        const char *name, uint32_t mode, int64_t val,
                                        const char *init_text) {
    struct dp_inode *in = dp_find_child(parent_ino, name);
    if (in)
        return in;
    return dp_new_inode(fs, kind, parent_ino, name, mode, val, init_text);
}

static int dp_name_ok(const char *s) {
    size_t n = strlen(s);
    if (!n || n > 63)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

// Tokenizer over slash-separated path; skips empty and "." components.
static int dp_next_tok(const char **cur, char *tok, size_t tsz) {
    const char *p = *cur;
    for (;;) {
        while (*p == '/')
            ++p;
        if (!*p) {
            *cur = p;
            tok[0] = 0;
            return 0;
        }
        size_t n = 0;
        int overflow = 0;
        while (*p && *p != '/') {
            if (n + 1 >= tsz)
                overflow = 1;
            if (!overflow)
                tok[n++] = *p;
            ++p;
        }
        while (*p == '/')
            ++p;
        if (overflow) {
            *cur = p;
            tok[0] = 0;
            return -1;
        }
        tok[n] = 0;
        *cur = p;
        if (strcmp(tok, "."))
            return 1;
    }
}

struct dp_top_spec {
    const char *name;
    uint32_t kind;
    uint32_t mode;
};

static const struct dp_top_spec dp_top_specs[] = {
    {"options", DP_N_DIR, 0040755},
    {"events", DP_N_DIR, 0040755},
    {"per_cpu", DP_N_DIR, 0040755},
    {"trace", DP_N_TRACE, 0100644},
    {"trace_pipe", DP_N_TRACE_PIPE, 0100444},
    {"trace_marker", DP_N_TRACE_MARKER, 0100644},
    {"trace_marker_raw", DP_N_TRACE_MARKER, 0100644},
    {"tracing_on", DP_N_TRACE_ON, 0100644},
    {"current_tracer", DP_N_CUR_TRACER, 0100644},
    {"available_tracers", DP_N_AVAIL_TRACERS, 0100444},
    {"buffer_size_kb", DP_N_BUF_SIZE, 0100644},
    {"trace_clock", DP_N_CLOCK, 0100644},
    {"available_events", DP_N_AVAIL_EVENTS, 0100444},
    {"set_event", DP_N_SET_EVENT, 0100644},
    {"set_event_pid", DP_N_TEXT, 0100644},
    {"snapshot", DP_N_SNAPSHOT, 0100644},
    {"snapshot_raw", DP_N_SNAPSHOT, 0100444},
    {"saved_cmdlines", DP_N_SAVED_CMDLINES, 0100444},
    {"saved_cmdlines_size", DP_N_SAVED_CMDLINES_SIZE, 0100644},
    {"no_filter_events", DP_N_TEXT, 0100644},
    {"available_filter_functions", DP_N_AVAIL_FILTER_FUNCS, 0100444},
    {"available_filter_functions_addrs", DP_N_AVAIL_FILTER_FUNCS, 0100444},
    {"kprobe_events", DP_N_KPROBE_EVENTS, 0100644},
    {"uprobe_events", DP_N_UPROBE_EVENTS, 0100644},
};

static void dp_signal_trace_pipes(void) {
    if (dp_notify) {
        zx_object_signal(dp_notify, 0, ZX_USER_SIGNAL_0);
        return;
    }
    for (unsigned i = fd_find(0, 1); i < MAXFD; i = fd_find(i + 1, 1)) {
        const struct file *f = handles[i].file;
        if (!f || !debug_pseudo_node_is(f) || !handles[i].event)
            continue;
        const struct dp_open *o = (const struct dp_open *)f;
        if (o->kind == DP_N_TRACE_PIPE)
            zx_object_signal(handles[i].event, 0, ZX_USER_SIGNAL_0);
    }
}

static size_t dp_trace_budget_bytes(void) {
    uint64_t b = (uint64_t)dp_buffer_kb * 1024u;
    if (b < DP_TRACE_MIN_BUDGET)
        b = DP_TRACE_MIN_BUDGET;
    if (b > DP_TRACE_MAX_BYTES)
        b = DP_TRACE_MAX_BYTES;
    return (size_t)b;
}

// Record lengths and payload use separate rings. A default 1 MiB trace
// never dirties the remaining 31 MiB even under continuous marker traffic.
static void dp_trace_copy(char *out, size_t skip, size_t len) {
    size_t cap = dp_trace_budget_bytes();
    size_t at = (dp_state->start + skip) % cap;
    size_t first = len < cap - at ? len : cap - at;
    memcpy(out, dp_state->ring + at, first);
    if (first < len)
        memcpy(out + first, dp_state->ring, len - first);
}

static void dp_trace_pop(void) {
    size_t n = dp_state->lengths[dp_head];
    dp_state->start = (dp_state->start + n) % dp_trace_budget_bytes();
    dp_ring_bytes -= n;
    dp_head = (dp_head + 1) % DP_TRACE_MAX_LINES;
    --dp_count;
    ++dp_base_seq;
    dp_state->pipe_sub = 0;
}

static int dp_trace_resize(uint32_t kb) {
    if (kb == dp_buffer_kb)
        return 0;
    size_t old = dp_trace_budget_bytes();
    size_t cap = (size_t)kb * 1024;
    if (cap < DP_TRACE_MIN_BUDGET)
        cap = DP_TRACE_MIN_BUDGET;
    if (cap != old && dp_ring_bytes) {
        char *tmp = malloc(dp_ring_bytes < cap ? dp_ring_bytes : cap);
        if (!tmp)
            return -DP_ENOMEM;
        while (dp_ring_bytes > cap)
            dp_trace_pop();
        dp_trace_copy(tmp, 0, dp_ring_bytes);
        memcpy(dp_state->ring, tmp, dp_ring_bytes);
        free(tmp);
        dp_state->start = 0;
    } else if (!dp_ring_bytes) {
        dp_state->start = 0;
    }
#ifdef __Fuchsia__
    size_t discard = (cap + 4095UL) & ~4095UL;
    if (discard < old)
        zx_vmo_op_range(dp_state_vmo, ZX_VMO_OP_DECOMMIT,
                        offsetof(struct dp_superblock, ring) + discard,
                        ((old + 4095UL) & ~4095UL) - discard, NULL, 0);
#endif
    dp_buffer_kb = kb;
    return 0;
}

static int dp_trace_insert(const char *line, size_t len) {
    size_t budget = dp_trace_budget_bytes();
    if (!len || len >= DP_TRACE_SLOT)
        return -DP_EINVAL;
    int overwrite = !dp_opt_overwrite || dp_opt_overwrite->val != 0;
    while (dp_count && (dp_count >= DP_TRACE_MAX_LINES || dp_ring_bytes + len > budget)) {
        if (!overwrite)
            return 0;
        dp_trace_pop();
    }
    size_t at = (dp_state->start + dp_ring_bytes) % budget;
    size_t first = len < budget - at ? len : budget - at;
    memcpy(dp_state->ring + at, line, first);
    if (first < len)
        memcpy(dp_state->ring, line + first, len - first);
    dp_state->lengths[(dp_head + dp_count) % DP_TRACE_MAX_LINES] = (uint16_t)len;
    dp_ring_bytes += len;
    ++dp_count;
    ++dp_total_written;
    dp_signal_trace_pipes();
    return 0;
}

static uint64_t dp_clock_now_us(void) {
    if (dp_clock_sel == 2) {
        ++dp_counter_clock;
        return dp_counter_clock * 1000u;
    }
    return (uint64_t)zx_clock_get_monotonic() / 1000u;
}

static int dp_trace_append_tagged(const char *tag, const char *text, size_t tlen) {
    if (tlen > 1024)
        tlen = 1024;
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    (void)uid;
    (void)gid;
    unsigned cpu = atomic_fetch_add_explicit(&dp_cpu_rr, 1, memory_order_relaxed) % 16u;
    uint64_t us = dp_clock_now_us();
    char line[DP_TRACE_SLOT];
    int n = snprintf(line, sizeof line, "%-15.15s-%-5u [%03u] .... %" PRIu64 ".%06" PRIu64 ": %s: %.*s\n",
                     "guest", pid, cpu, us / 1000000u, us % 1000000u, tag, (int)tlen, text);
    if (n < 0)
        return -DP_EIO;
    size_t len = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
    return dp_trace_insert(line, len);
}

static char *dp_render_trace(size_t *len_out) {
    char hdr[192];
    dp_lock(&dp_trace_lock);
    int hn = snprintf(hdr, sizeof hdr, "# tracer: %s\n#\n# entries-in-buffer/entries-written: %zu/%" PRIu64 "\n#\n",
                      dp_tracer ? "function" : "nop", dp_count, dp_total_written);
    size_t hlen = hn > 0 ? (size_t)hn : 0;
    if (hlen >= sizeof hdr)
        hlen = sizeof hdr - 1;
    size_t visible = dp_ring_bytes - dp_state->pipe_sub;
    char *out = malloc(hlen + visible + 1);
    if (out) {
        memcpy(out, hdr, hlen);
        dp_trace_copy(out + hlen, dp_state->pipe_sub, visible);
        out[hlen + visible] = 0;
        *len_out = hlen + visible;
    }
    dp_unlock(&dp_trace_lock);
    if (!out) {
        out = dp_strndup0("# tracer: nop\n#\n", 15);
        *len_out = out ? 15 : 0;
    }
    return out;
}

static void dp_trace_clear_ring(void) {
    dp_lock(&dp_trace_lock);
    dp_state->pipe_sub = 0;
    if (dp_notify)
        zx_object_signal(dp_notify, ZX_USER_SIGNAL_0, 0);
    dp_base_seq += dp_count;
    dp_state->start = dp_head = dp_count = dp_ring_bytes = 0;
    dp_unlock(&dp_trace_lock);
}

static struct dp_inode *dp_percpu_make(unsigned n) {
    struct dp_inode *percpu = dp_find_child(dp_trace_root->ino, "per_cpu");
    if (!percpu)
        return NULL;
    char name[24];
    snprintf(name, sizeof name, "cpu%u", n);
    struct dp_inode *dir = dp_find_or_make(DP_FS_TRACE, DP_N_DIR, percpu->ino, name, 0040755, 0, NULL);
    if (!dir)
        return NULL;
    if (!dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_TRACE, dir->ino, "trace", 0100444, 0, NULL) ||
        !dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_BUF_SIZE, dir->ino, "buffer_size_kb", 0100644, -1, NULL) ||
        !dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_SNAPSHOT, dir->ino, "snapshot", 0100644, 0, NULL) ||
        !dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_SNAPSHOT, dir->ino, "snapshot_raw", 0100444, 0, NULL))
        return NULL;
    return dir;
}

static struct dp_inode *dp_event_dir_make(struct dp_inode *group, const char *evname) {
    struct dp_inode *ev = dp_find_or_make(DP_FS_TRACE, DP_N_DIR, group->ino, evname, 0040755, 0, NULL);
    if (!ev)
        return NULL;
    if (!dp_find_or_make(DP_FS_TRACE, DP_N_EVENT_ENABLE, ev->ino, "enable", 0100644, 0, NULL) ||
        !dp_find_or_make(DP_FS_TRACE, DP_N_EVENT_ID, ev->ino, "id", 0100444, 0, NULL) ||
        !dp_find_or_make(DP_FS_TRACE, DP_N_EVENT_FORMAT, ev->ino, "format", 0100444, 0, NULL))
        return NULL;
    return ev;
}

static int dp_trace_init(void) {
    if (dp_state->trace_ready)
        return 0;
    if (!dp_trace_root) {
        dp_state->trace_id = dp_id(dp_new_inode(DP_FS_TRACE, DP_N_DIR, 0, "", 0040755, 0, NULL));
        if (!dp_trace_root)
            return -DP_ENOMEM;
    }
    for (size_t i = 0; i < sizeof dp_top_specs / sizeof dp_top_specs[0]; ++i) {
        const struct dp_top_spec *s = &dp_top_specs[i];
        if (!dp_find_or_make(DP_FS_TRACE, s->kind, dp_trace_root->ino, s->name, s->mode, 0, NULL))
            return -DP_ENOMEM;
    }
    dp_state->options_id = dp_id(dp_find_child(dp_trace_root->ino, "options"));
    dp_state->events_id = dp_id(dp_find_child(dp_trace_root->ino, "events"));
    if (!dp_options_dir || !dp_events_dir)
        return -DP_ENOMEM;
    dp_state->overwrite_id = dp_id(dp_find_or_make(DP_FS_TRACE, DP_N_OPT_BOOL, dp_options_dir->ino, "overwrite", 0100644, 1, NULL));
    static const struct { const char *name; int def; } opts[] = {
        {"print-tgid", 1}, {"record-tgid", 1}, {"record-cmd", 1}, {"context-info", 1},
        {"irq-info", 1}, {"markers", 1}, {"sym-offset", 0}, {"sym-addr", 0},
        {"stacktrace", 0}, {"latency-format", 0}, {"disable_on_free", 0}, {"function-trace", 1},
    };
    for (size_t i = 0; i < sizeof opts / sizeof opts[0]; ++i)
        if (!dp_find_or_make(DP_FS_TRACE, DP_N_OPT_BOOL, dp_options_dir->ino, opts[i].name, 0100644, opts[i].def, NULL))
            return -DP_ENOMEM;
    if (!dp_find_or_make(DP_FS_TRACE, DP_N_EVENT_ENABLE, dp_events_dir->ino, "enable", 0100644, 0, NULL) ||
        !dp_find_or_make(DP_FS_TRACE, DP_N_HEADER_PAGE, dp_events_dir->ino, "header_page", 0100444, 0, NULL))
        return -DP_ENOMEM;
    for (size_t i = 0; i < sizeof dp_seed_groups / sizeof dp_seed_groups[0]; ++i) {
        struct dp_inode *g = dp_find_or_make(DP_FS_TRACE, DP_N_DIR, dp_events_dir->ino,
                                             dp_seed_groups[i], 0040755, 0, NULL);
        if (!g || !dp_find_or_make(DP_FS_TRACE, DP_N_EVENT_ENABLE, g->ino, "enable", 0100644, 0, NULL))
            return -DP_ENOMEM;
    }
    for (size_t i = 0; i < sizeof dp_seed_events / sizeof dp_seed_events[0]; ++i) {
        const char *slash = strchr(dp_seed_events[i], '/');
        if (!slash)
            continue;
        char gname[64], ename[64];
        size_t gl = (size_t)(slash - dp_seed_events[i]);
        if (gl >= sizeof gname)
            continue;
        memcpy(gname, dp_seed_events[i], gl);
        gname[gl] = 0;
        snprintf(ename, sizeof ename, "%s", slash + 1);
        struct dp_inode *g = dp_find_child(dp_events_dir->ino, gname);
        if (!g)
            g = dp_find_or_make(DP_FS_TRACE, DP_N_DIR, dp_events_dir->ino, gname, 0040755, 0, NULL);
        if (!g || !dp_event_dir_make(g, ename))
            return -DP_ENOMEM;
    }
    for (unsigned cpu = 0; cpu < 16; ++cpu)
        if (!dp_percpu_make(cpu))
            return -DP_ENOMEM;
    dp_state->trace_ready = 1;
    return 0;
}

static int dp_debug_init(void) {
    if (!dp_debug_root) {
        dp_state->debug_id = dp_id(dp_new_inode(DP_FS_DEBUG, DP_N_DIR, 0, "", 0040755, 0, NULL));
        if (!dp_debug_root)
            return -DP_ENOMEM;
    }
    dp_state->freqdump_id = dp_id(dp_find_or_make(DP_FS_DEBUG, DP_N_DIR, dp_debug_root->ino, "freqdump", 0040755, 0, NULL));
    if (!dp_debug_freqdump ||
        !dp_find_or_make(DP_FS_DEBUG, DP_N_TEXT, dp_debug_freqdump->ino, "loadmonitor_enable", 0100660, 0, "0\n") ||
        !dp_find_or_make(DP_FS_DEBUG, DP_N_TEXT, dp_debug_freqdump->ino, "loadmonitor_disable", 0100660, 0, "0\n"))
        return -DP_ENOMEM;
    return 0;
}

static struct dp_inode *dp_trace_resolve(const char *rel, int materialize, int *err) {
    *err = 0;
    if (dp_trace_init())
        return NULL;
    const char *cur = rel;
    char tok[96];
    int r = dp_next_tok(&cur, tok, sizeof tok);
    if (r < 0) {
        *err = -DP_ENAMETOOLONG;
        return NULL;
    }
    if (!r)
        return dp_trace_root;
    const struct dp_top_spec *spec = NULL;
    for (size_t i = 0; i < sizeof dp_top_specs / sizeof dp_top_specs[0]; ++i)
        if (!strcmp(dp_top_specs[i].name, tok)) {
            spec = &dp_top_specs[i];
            break;
        }
    if (!spec) {
        *err = -DP_ENOENT;
        return NULL;
    }
    struct dp_inode *top = dp_find_child(dp_trace_root->ino, spec->name);
    if (!top) {
        if (!materialize) {
            *err = -DP_ENOENT;
            return NULL;
        }
        top = dp_find_or_make(DP_FS_TRACE, spec->kind, dp_trace_root->ino, spec->name, spec->mode, 0, NULL);
    }
    if (spec->kind != DP_N_DIR) {
        char extra[8];
        if (dp_next_tok(&cur, extra, sizeof extra)) {
            *err = -DP_ENOTDIR;
            return NULL;
        }
        return top;
    }

    if (spec->kind == DP_N_DIR && !strcmp(spec->name, "options")) {
        r = dp_next_tok(&cur, tok, sizeof tok);
        if (r < 0 || !r) {
            if (r < 0)
                *err = -DP_ENAMETOOLONG;
            return r < 0 ? NULL : top;
        }
        char t2[8];
        if (dp_next_tok(&cur, t2, sizeof t2)) {
            *err = -DP_ENOENT;
            return NULL;
        }
        if (!dp_name_ok(tok)) {
            *err = -DP_ENOENT;
            return NULL;
        }
        struct dp_inode *in = dp_find_child(top->ino, tok);
        if (!in && materialize)
            in = dp_new_inode(DP_FS_TRACE, DP_N_OPT_BOOL, top->ino, tok, 0100644, 0, NULL);
        if (!in)
            *err = -DP_ENOENT;
        return in;
    }

    if (!strcmp(spec->name, "per_cpu")) {
        r = dp_next_tok(&cur, tok, sizeof tok);
        if (r < 0 || !r) {
            if (r < 0)
                *err = -DP_ENAMETOOLONG;
            return r < 0 ? NULL : top;
        }
        if (strncmp(tok, "cpu", 3) || !tok[3]) {
            *err = -DP_ENOENT;
            return NULL;
        }
        unsigned long n = 0;
        for (const char *p = tok + 3; *p; ++p) {
            if (*p < '0' || *p > '9') {
                *err = -DP_ENOENT;
                return NULL;
            }
            n = n * 10 + (unsigned)(*p - '0');
            if (n > 255) {
                *err = -DP_ENOENT;
                return NULL;
            }
        }
        struct dp_inode *cdir = dp_find_child(top->ino, tok);
        if (!cdir) {
            if (!materialize) {
                *err = -DP_ENOENT;
                return NULL;
            }
            cdir = dp_find_or_make(DP_FS_TRACE, DP_N_DIR, top->ino, tok, 0040755, 0, NULL);
            if (cdir &&
                (!dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_TRACE, cdir->ino, "trace", 0100444, 0, NULL) ||
                 !dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_BUF_SIZE, cdir->ino, "buffer_size_kb", 0100644, -1, NULL) ||
                 !dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_SNAPSHOT, cdir->ino, "snapshot", 0100644, 0, NULL) ||
                 !dp_find_or_make(DP_FS_TRACE, DP_N_PERCPU_SNAPSHOT, cdir->ino, "snapshot_raw", 0100444, 0, NULL)))
                cdir = NULL;
        }
        if (!cdir) {
            *err = -DP_ENOENT;
            return NULL;
        }
        r = dp_next_tok(&cur, tok, sizeof tok);
        if (r < 0 || !r) {
            if (r < 0)
                *err = -DP_ENAMETOOLONG;
            return r < 0 ? NULL : cdir;
        }
        char t3[8];
        if (dp_next_tok(&cur, t3, sizeof t3)) {
            *err = -DP_ENOENT;
            return NULL;
        }
        struct dp_inode *in = dp_find_child(cdir->ino, tok);
        if (!in || (strcmp(tok, "trace") && strcmp(tok, "buffer_size_kb") &&
                    strcmp(tok, "snapshot") && strcmp(tok, "snapshot_raw"))) {
            *err = -DP_ENOENT;
            return NULL;
        }
        return in;
    }

    // events subtree
    r = dp_next_tok(&cur, tok, sizeof tok);
    if (r < 0 || !r) {
        if (r < 0)
            *err = -DP_ENAMETOOLONG;
        return r < 0 ? NULL : top;
    }
    char t2[96];
    int r2 = dp_next_tok(&cur, t2, sizeof t2);
    if (r2 < 0) {
        *err = -DP_ENAMETOOLONG;
        return NULL;
    }
    if (!strcmp(tok, "enable") || !strcmp(tok, "header_page")) {
        if (r2) {
            *err = -DP_ENOTDIR;
            return NULL;
        }
        return dp_find_child(top->ino, tok);
    }
    if (!dp_name_ok(tok)) {
        *err = -DP_ENOENT;
        return NULL;
    }
    struct dp_inode *group = dp_find_child(top->ino, tok);
    if (!group && materialize) {
        group = dp_new_inode(DP_FS_TRACE, DP_N_DIR, top->ino, tok, 0040755, 0, NULL);
        if (group && !dp_find_or_make(DP_FS_TRACE, DP_N_EVENT_ENABLE, group->ino, "enable", 0100644, 0, NULL))
            group = NULL;
    }
    if (!group) {
        *err = -DP_ENOENT;
        return NULL;
    }
    if (!r2)
        return group;
    if (!strcmp(t2, "enable")) {
        return dp_find_child(group->ino, "enable");
    }
    if (!dp_name_ok(t2)) {
        *err = -DP_ENOENT;
        return NULL;
    }
    struct dp_inode *ev = dp_find_child(group->ino, t2);
    if (!ev && materialize)
        ev = dp_event_dir_make(group, t2);
    if (!ev) {
        *err = -DP_ENOENT;
        return NULL;
    }
    char t3[64];
    int r3 = dp_next_tok(&cur, t3, sizeof t3);
    if (r3 < 0 || !r3) {
        if (r3 < 0)
            *err = -DP_ENAMETOOLONG;
        return r3 < 0 ? NULL : ev;
    }
    char t4[8];
    if (dp_next_tok(&cur, t4, sizeof t4)) {
        *err = -DP_ENOENT;
        return NULL;
    }
    if (!strcmp(t3, "enable") || !strcmp(t3, "id") || !strcmp(t3, "format"))
        return dp_find_child(ev->ino, t3);
    if (!strcmp(t3, "filter")) {
        struct dp_inode *f = dp_find_child(ev->ino, "filter");
        if (!f && materialize)
            f = dp_new_inode(DP_FS_TRACE, DP_N_FILTER, ev->ino, "filter", 0100644, 0, "none\n");
        return f;
    }
    *err = -DP_ENOENT;
    return NULL;
}

static struct dp_inode *dp_debug_resolve(const char *rel, int materialize, int *err) {
    *err = 0;
    int rc = dp_debug_init();
    if (rc) {
        *err = rc;
        return NULL;
    }
    const char *cur = rel;
    char tok[64];
    int r = dp_next_tok(&cur, tok, sizeof tok);
    if (r < 0) {
        *err = -DP_ENAMETOOLONG;
        return NULL;
    }
    if (!r)
        return dp_debug_root;
    if (!strcmp(tok, "tracing")) {
        // Reuse tracefs tree; `cur` points just past the "tracing" component.
        return dp_trace_resolve(cur, materialize, err);
    }
    if (strcmp(tok, "freqdump")) {
        *err = -DP_ENOENT;
        return NULL;
    }
    r = dp_next_tok(&cur, tok, sizeof tok);
    if (r < 0) {
        *err = -DP_ENAMETOOLONG;
        return NULL;
    }
    if (!r)
        return dp_debug_freqdump;
    char extra[8];
    if (dp_next_tok(&cur, extra, sizeof extra)) {
        *err = -DP_ENOENT;
        return NULL;
    }
    if (strcmp(tok, "loadmonitor_enable") && strcmp(tok, "loadmonitor_disable")) {
        *err = -DP_ENOENT;
        return NULL;
    }
    struct dp_inode *in = dp_find_child(dp_debug_freqdump->ino, tok);
    if (!in)
        *err = -DP_ENOENT;
    return in;
}

static int dp_pstore_append_locked(const char *data, size_t len) {
    if (!len)
        return 0;
    if (zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK)
        return -DP_EIO;
    uint64_t head = dp_ps_scratch.console_written;
    if (len > DP_PS_RING_SIZE) {
        size_t skip = len - DP_PS_RING_SIZE;
        data += skip;
        len -= skip;
        head += skip;
    }
    size_t pos = (size_t)(head % DP_PS_RING_SIZE);
    size_t first = len < DP_PS_RING_SIZE - pos ? len : DP_PS_RING_SIZE - pos;
    if (zx_vmo_write(dp_pstore_vmo, data, DP_PS_RING_OFF + pos, first) != ZX_OK)
        return -DP_EIO;
    if (len > first && zx_vmo_write(dp_pstore_vmo, data + first, DP_PS_RING_OFF, len - first) != ZX_OK)
        return -DP_EIO;
    dp_ps_scratch.console_written = head + len;
    if (zx_vmo_write(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK)
        return -DP_EIO;
    return 0;
}

static int dp_pstore_ensure_locked(void) {
    if (dp_pstore_vmo)
        return 0;
    zx_handle_t vmo = 0;
    if (zx_vmo_create(DP_PS_VMO_SIZE, 0, &vmo) != ZX_OK)
        return -DP_ENOMEM;
    memset(&dp_ps_scratch, 0, sizeof dp_ps_scratch);
    dp_ps_scratch.magic = DP_PS_MAGIC;
    dp_ps_scratch.version = 1;
    dp_ps_scratch.next_ino = 0x500000u;
    dp_ps_scratch.root_mode = 0040755;
    struct dp_ps_rec *r = &dp_ps_scratch.recs[0];
    r->ino = dp_ps_scratch.next_ino++;
    r->mode = 0100444;
    r->used = 1;
    r->is_console = 1;
    strcpy(r->name, "console-ramoops-0");
    if (zx_vmo_write(vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK) {
        zx_handle_close(vmo);
        return -DP_EIO;
    }
    dp_pstore_vmo = vmo;
    static const char seed[] = "[pstore] Zircon VMO ramoops console buffer attached\n";
    return dp_pstore_append_locked(seed, sizeof seed - 1);
}

static int dp_pstore_ensure(void) {
    dp_lock(&dp_ps_lock);
    int rc = dp_pstore_ensure_locked();
    dp_unlock(&dp_ps_lock);
    return rc;
}

void pstore_console_append(const char *data, size_t len) {
    if (debug_pseudo_start())
        return;
    DP_GUARD();
    if (!data || !len)
        return;
    dp_lock(&dp_ps_lock);
    if (!dp_pstore_ensure_locked())
        dp_pstore_append_locked(data, len);
    dp_unlock(&dp_ps_lock);
}

static size_t dp_pstore_read_rec_locked(const struct dp_ps_header *h, const struct dp_ps_rec *r,
                                        int slot, size_t pos, char *dst, size_t want);
// Snapshot the persistent ramoops console ring (shared VMO) for /proc/kmsg fallback.
long pstore_console_snapshot(char *dst, size_t cap) {
    if (!dst || !cap)
        return 0;
    if (debug_pseudo_start())
        return -DP_EIO;
    DP_GUARD();
    dp_lock(&dp_ps_lock);
    int rc = dp_pstore_ensure_locked();
    if (rc || zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK) {
        dp_unlock(&dp_ps_lock);
        return -DP_EIO;
    }
    long result = 0;
    for (unsigned i = 0; i < DP_PS_MAX_RECS; ++i) {
        struct dp_ps_rec *r = &dp_ps_scratch.recs[i];
        if (r->used && r->is_console) {
            size_t n = dp_pstore_read_rec_locked(&dp_ps_scratch, r, (int)i, 0, dst, cap);
            result = n == (size_t)-1 ? -DP_EIO : (long)n;
            break;
        }
    }
    dp_unlock(&dp_ps_lock);
    return result;
}

static int dp_pstore_put_record(const char *name, const char *data, size_t len, int replace) {
    if (debug_pseudo_start())
        return -DP_ENOMEM;
    DP_GUARD();
    if (!name || !*name || !dp_name_ok(name))
        return -DP_EINVAL;
    if (len > DP_PS_REC_DATA_SIZE || (len && !data))
        return -DP_EINVAL;
    dp_lock(&dp_ps_lock);
    int rc = dp_pstore_ensure_locked();
    if (rc)
        goto out;
    if (zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK) {
        rc = -DP_EIO;
        goto out;
    }
    int slot = -1;
    for (unsigned i = 0; i < DP_PS_MAX_RECS; ++i) {
        struct dp_ps_rec *r = &dp_ps_scratch.recs[i];
        if (r->used && !strcmp(r->name, name)) {
            if (replace && !r->is_console) {
                slot = (int)i;
                break;
            }
            rc = -DP_EEXIST;
            goto out;
        }
        if (!r->used && slot < 0)
            slot = (int)i;
    }
    if (slot < 0) {
        rc = -DP_ENOSPC;
        goto out;
    }
    struct dp_ps_rec *r = &dp_ps_scratch.recs[slot];
    memset(r, 0, sizeof *r);
    r->ino = dp_ps_scratch.next_ino++;
    r->mode = replace ? 0100400 : 0100444;
    r->size = len;
    r->used = 1;
    snprintf(r->name, sizeof r->name, "%s", name);
    if (len && zx_vmo_write(dp_pstore_vmo, data, DP_PS_DATA_OFF + (uint64_t)slot * DP_PS_REC_DATA_SIZE, len) != ZX_OK) {
        memset(r, 0, sizeof *r);
        rc = -DP_EIO;
        goto out;
    }
    rc = zx_vmo_write(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK ? 0 : -DP_EIO;
out:
    dp_unlock(&dp_ps_lock);
    return rc;
}

int debug_pseudo_pstore_add_record(const char *name, const char *data, size_t len) {
    return dp_pstore_put_record(name, data, len, 0);
}

zx_handle_t debug_pseudo_pstore_vmo_dup(void) {
    if (debug_pseudo_start())
        return 0;
    DP_GUARD();
    zx_handle_t out = 0;
    dp_lock(&dp_ps_lock);
    if (!dp_pstore_ensure_locked())
        if (zx_handle_duplicate(dp_pstore_vmo, ZX_RIGHT_SAME_RIGHTS, &out) != ZX_OK)
            out = 0;
    dp_unlock(&dp_ps_lock);
    return out;
}

int debug_pseudo_pstore_adopt_vmo(zx_handle_t vmo) {
    if (debug_pseudo_start())
        return -DP_ENOMEM;
    DP_GUARD();
    if (!vmo)
        return -DP_EINVAL;
    uint64_t magic = 0;
    if (zx_vmo_read(vmo, &magic, 0, sizeof magic) != ZX_OK)
        return -DP_EIO;
    if (magic != DP_PS_MAGIC)
        return -DP_EINVAL;
    zx_handle_t dup = 0;
    if (zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &dup) != ZX_OK)
        return -DP_EIO;
    dp_lock(&dp_ps_lock);
    zx_handle_t old = dp_pstore_vmo;
    dp_pstore_vmo = dup;
    dp_unlock(&dp_ps_lock);
    if (old)
        zx_handle_close(old);
    return 0;
}

static size_t dp_pstore_rec_size(const struct dp_ps_header *h, const struct dp_ps_rec *r) {
    if (r->is_console)
        return h->console_written < DP_PS_RING_SIZE ? (size_t)h->console_written : DP_PS_RING_SIZE;
    return (size_t)r->size;
}

static size_t dp_pstore_read_rec_locked(const struct dp_ps_header *h, const struct dp_ps_rec *r, int slot,
                                        size_t pos, char *dst, size_t want) {
    size_t size = dp_pstore_rec_size(h, r);
    if (pos >= size || !want)
        return 0;
    size_t n = want < size - pos ? want : size - pos;
    if (r->is_console) {
        uint64_t start = h->console_written - (uint64_t)size + (uint64_t)pos;
        uint64_t phys = start % DP_PS_RING_SIZE;
        size_t first = n < DP_PS_RING_SIZE - phys ? n : DP_PS_RING_SIZE - phys;
        if (zx_vmo_read(dp_pstore_vmo, dst, DP_PS_RING_OFF + phys, first) != ZX_OK)
            return (size_t)-1;
        if (n > first && zx_vmo_read(dp_pstore_vmo, dst + first, DP_PS_RING_OFF, n - first) != ZX_OK)
            return (size_t)-1;
        return n;
    }
    if (zx_vmo_read(dp_pstore_vmo, dst, DP_PS_DATA_OFF + (uint64_t)slot * DP_PS_REC_DATA_SIZE + pos, n) != ZX_OK)
        return (size_t)-1;
    return n;
}

static int dp_path_map(const char *path, int *tree_out, const char **rel_out,
                       unsigned long *mflags_out) {
    if (!path || path[0] != '/')
        return 0;
    size_t best = 0;
    int fs = DP_FS_NONE;
    const char *rel = NULL;
    unsigned long mflags = 0;
    for (unsigned i = 0; i < dp_mount_count; ++i) {
        const struct dp_mount *m = &dp_mounts[i];
        if (!m->active)
            continue;
        size_t tl = strlen(m->target);
        if (!dp_below_n(path, m->target, tl))
            continue;
        const char *suf = path + tl;
        if (m->fs == DP_FS_DEBUG &&
            (!strcmp(suf, "/tracing") || !strncmp(suf, "/tracing/", 9))) {
            size_t plen = tl + 8;
            if (plen > best) {
                best = plen;
                fs = DP_FS_TRACE;
                rel = suf + 8;
                mflags = m->flags;
            }
        } else if (tl > best) {
            best = tl;
            fs = m->fs;
            rel = suf;
            mflags = m->flags;
        }
    }
    if (fs == DP_FS_NONE && (dp_trace_root || dp_mount_count)) {
        static const char alias[] = "/sys/kernel/debug/tracing";
        size_t alen = sizeof alias - 1;
        int have_tf = 0, have_df = 0;
        for (unsigned i = 0; i < dp_mount_count; ++i) {
            if (!dp_mounts[i].active)
                continue;
            if (dp_mounts[i].fs == DP_FS_TRACE)
                have_tf = 1;
            if (dp_mounts[i].fs == DP_FS_DEBUG)
                have_df = 1;
        }
        if ((have_tf || have_df) && dp_below_n(path, alias, alen)) {
            best = alen;
            fs = DP_FS_TRACE;
            rel = path + alen;
            mflags = 0;
            for (unsigned i = 0; i < dp_mount_count; ++i)
                if (dp_mounts[i].active && (dp_mounts[i].fs == (have_tf ? DP_FS_TRACE : DP_FS_DEBUG))) {
                    mflags = dp_mounts[i].flags;
                    break;
                }
        }
    }
    if (!best)
        return DP_FS_NONE;
    *tree_out = fs;
    *rel_out = rel;
    *mflags_out = mflags;
    return fs;
}

struct dp_lookup {
    int tree;
    int is_dir;
    int is_root;
    int rec_idx;
    unsigned long mflags;
    uint32_t ino, mode, uid, gid;
    uint64_t size;
    struct dp_inode *in;
    struct dp_ps_rec rec;
};

static int dp_lookup_path(const char *path, int materialize, struct dp_lookup *out) {
    memset(out, 0, sizeof *out);
    const char *rel = NULL;
    int tree = DP_FS_NONE;
    if (!dp_path_map(path, &tree, &rel, &out->mflags))
        return -DP_ENOSYS; // -38: outside pseudo mounts
    out->tree = tree;
    if (tree == DP_FS_PSTORE) {
        dp_lock(&dp_ps_lock);
        int rc = dp_pstore_ensure_locked();
        if (rc) {
            dp_unlock(&dp_ps_lock);
            return rc;
        }
        if (zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK) {
            dp_unlock(&dp_ps_lock);
            return -DP_EIO;
        }
        out->rec_idx = -1;
        out->in = NULL;
        while (*rel == '/')
            ++rel;
        if (!*rel) {
            out->is_dir = 1;
            out->is_root = 1;
            out->ino = 1;
            out->mode = dp_ps_scratch.root_mode;
            out->uid = dp_ps_scratch.root_uid;
            out->gid = dp_ps_scratch.root_gid;
            dp_unlock(&dp_ps_lock);
            return 0;
        }
        size_t nl = strcspn(rel, "/");
        if (rel[nl] != 0 || !nl || nl >= 64) {
            dp_unlock(&dp_ps_lock);
            return -DP_ENOENT;
        }
        for (unsigned i = 0; i < DP_PS_MAX_RECS; ++i) {
            struct dp_ps_rec *r = &dp_ps_scratch.recs[i];
            if (!r->used || strlen(r->name) != nl || strncmp(r->name, rel, nl))
                continue;
            out->rec = *r;
            out->rec_idx = (int)i;
            out->ino = (uint32_t)r->ino;
            out->mode = r->mode;
            out->uid = r->uid;
            out->gid = r->gid;
            out->size = dp_pstore_rec_size(&dp_ps_scratch, r);
            dp_unlock(&dp_ps_lock);
            return 0;
        }
        dp_unlock(&dp_ps_lock);
        return -DP_ENOENT;
    }
    int err = 0;
    struct dp_inode *in = tree == DP_FS_TRACE ?
        dp_trace_resolve(rel, materialize, &err) : dp_debug_resolve(rel, materialize, &err);
    if (!in)
        return err ? err : -DP_ENOENT;
    out->in = in;
    out->ino = in->ino;
    out->mode = in->mode;
    out->uid = in->uid;
    out->gid = in->gid;
    out->is_dir = (in->mode >> 12) == 4;
    out->is_root = (in->ino_parent == 0);
    out->size = in->kind == DP_N_TEXT || in->kind == DP_N_FILTER || in->kind == DP_N_KPROBE_EVENTS ||
                in->kind == DP_N_UPROBE_EVENTS ? (dp_text(in) ? strlen(dp_text(in)) : 0) : 0;
    return 0;
}

static int dp_perm_check(uint32_t mode, uint32_t uid, uint32_t gid, unsigned long mflags,
                         int is_dir, unsigned want_mask) {
    if ((mflags & DP_M_RDONLY) && (want_mask & 2))
        return -DP_EROFS;
    unsigned pid, euid, egid;
    guest_ids(&pid, &euid, &egid);
    (void)pid;
    if (!euid) {
        if ((want_mask & 1) && !is_dir && !(mode & 0111u))
            return -DP_EACCES;
        return 0;
    }
    unsigned shift = euid == uid ? 6u : egid == gid ? 3u : 0u;
    unsigned bits = (mode >> shift) & 7u;
    return (bits & want_mask) == want_mask ? 0 : -DP_EACCES;
}

int debug_pseudo_node_is(const struct file *file) {
    return file && file->data == &dp_marker;
}

int debug_pseudo_is_mount(const char *path) {
    if (!dp_possible(path))
        return 0;
    DP_GUARD();
    if (!path || path[0] != '/')
        return 0;
    for (unsigned i = 0; i < dp_mount_count; ++i)
        if (dp_mounts[i].active && !strcmp(dp_mounts[i].target, path))
            return 1;
    if (!strcmp(path, "/sys/kernel/debug/tracing")) {
        int t = DP_FS_NONE;
        const char *rel;
        unsigned long mf;
        return dp_path_map(path, &t, &rel, &mf) == DP_FS_TRACE;
    }
    return 0;
}

unsigned debug_pseudo_statfs_magic(const char *path) {
    if (!dp_possible(path))
        return 0;
    DP_GUARD();
    struct dp_lookup lk;
    if (dp_lookup_path(path, 0, &lk))
        return 0;
    switch (lk.tree) {
    case DP_FS_TRACE:
        return DP_TRACEFS_MAGIC;
    case DP_FS_DEBUG:
        return DP_DEBUGFS_MAGIC;
    case DP_FS_PSTORE:
        return DP_PSTOREFS_MAGIC;
    default:
        return 0;
    }
}

static int dp_parse_octal_perms(const char *s, unsigned *out) {
    if (!s || !*s)
        return -1;
    unsigned long v = 0;
    for (const char *p = s; *p; ++p) {
        if (*p < '0' || *p > '7')
            return -1;
        v = v * 8 + (unsigned)(*p - '0');
        if (v > 07777)
            return -1;
    }
    *out = (unsigned)v;
    return 0;
}

static int dp_parse_uint_dec(const char *s, uint32_t max, uint32_t *out) {
    if (!s || !*s)
        return -1;
    uint64_t v = 0;
    for (const char *p = s; *p; ++p) {
        if (*p < '0' || *p > '9')
            return -1;
        v = v * 10 + (unsigned)(*p - '0');
        if (v > max)
            return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int dp_apply_mount_options(const char *options, unsigned *root_perms, int *perms_set,
                                  uint32_t *uid, int *uid_set, uint32_t *gid, int *gid_set) {
    if (!options || !*options)
        return 0;
    char buf[512];
    size_t n = strlen(options);
    if (n >= sizeof buf)
        return -DP_EINVAL;
    memcpy(buf, options, n + 1);
    char *cur = buf;
    while (cur && *cur) {
        char *comma = strchr(cur, ',');
        if (comma) {
            *comma = 0;
        }
        char *tok = cur;
        while (*tok == ' ')
            ++tok;
        if (!strncmp(tok, "mode=", 5)) {
            unsigned p = 0;
            if (dp_parse_octal_perms(tok + 5, &p))
                return -DP_EINVAL;
            *root_perms = p;
            *perms_set = 1;
        } else if (!strncmp(tok, "uid=", 4)) {
            uint32_t v = 0;
            if (dp_parse_uint_dec(tok + 4, 0x7fffffffu, &v))
                return -DP_EINVAL;
            *uid = v;
            *uid_set = 1;
        } else if (!strncmp(tok, "gid=", 4)) {
            uint32_t v = 0;
            if (dp_parse_uint_dec(tok + 4, 0x7fffffffu, &v))
                return -DP_EINVAL;
            *gid = v;
            *gid_set = 1;
        } else {
            // Benign mount-style tokens (nodev, nosuid, noexec, ro, rw) may appear in data.
            static const char *const benign[] = {"nodev", "nosuid", "noexec", "ro", "rw", "defaults", "sync", "dirsync"};
            int ok = 0;
            for (size_t i = 0; i < sizeof benign / sizeof benign[0]; ++i)
                if (!strcmp(tok, benign[i]))
                    ok = 1;
            if (!ok)
                return -DP_EINVAL;
        }
        cur = comma ? comma + 1 : NULL;
    }
    return 0;
}

static int dp_root_set_meta(int tree, unsigned perms, int perms_set,
                            uint32_t uid, int uid_set, uint32_t gid, int gid_set) {
    if (tree == DP_FS_TRACE || tree == DP_FS_DEBUG) {
        struct dp_inode *root = tree == DP_FS_TRACE ? dp_trace_root : dp_debug_root;
        if (!root)
            return -DP_ENOENT;
        if (perms_set)
            root->mode = (root->mode & 0170000u) | (perms & 07777u);
        if (uid_set)
            root->uid = uid;
        if (gid_set)
            root->gid = gid;
        return 0;
    }
    dp_lock(&dp_ps_lock);
    int rc = dp_pstore_ensure_locked();
    if (!rc) {
        if (zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK) {
            rc = -DP_EIO;
        } else {
            if (perms_set)
                dp_ps_scratch.root_mode = (dp_ps_scratch.root_mode & 0170000u) | (perms & 07777u);
            if (uid_set)
                dp_ps_scratch.root_uid = uid;
            if (gid_set)
                dp_ps_scratch.root_gid = gid;
            if (zx_vmo_write(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) != ZX_OK)
                rc = -DP_EIO;
        }
    }
    dp_unlock(&dp_ps_lock);
    return rc;
}

int debug_pseudo_mount(const char *type, const char *target, unsigned long flags, const char *options) {
    if (debug_pseudo_start())
        return -DP_ENOMEM;
    DP_GUARD();
    int tree;
    if (!type)
        return -DP_ENOSYS;
    if (!strcmp(type, "tracefs"))
        tree = DP_FS_TRACE;
    else if (!strcmp(type, "debugfs"))
        tree = DP_FS_DEBUG;
    else if (!strcmp(type, "pstore"))
        tree = DP_FS_PSTORE;
    else
        return -DP_ENOSYS;

    if (!target || target[0] != '/' || strlen(target) >= 512 || !strcmp(target, "/"))
        return -DP_EINVAL;
    if (!guest_mount_capable())
        return -DP_EPERM;
    if (flags & ~DP_MOUNT_FLAGS_OK)
        return -DP_EOPNOTSUPP;
    const struct file *existing = lookup(target);
    if (existing && (existing->mode >> 12) != 4)
        return -DP_ENOTDIR;

    if (tree == DP_FS_TRACE) {
        int rc = dp_trace_init();
        if (rc)
            return rc;
    } else if (tree == DP_FS_DEBUG) {
        int rc = dp_debug_init();
        if (rc)
            return rc;
    } else {
        int rc = dp_pstore_ensure();
        if (rc)
            return rc;
    }

    unsigned perms = 0755;
    int perms_set = 0, uid_set = 0, gid_set = 0;
    uint32_t uid = 0, gid = 0;
    int rc = dp_apply_mount_options(options, &perms, &perms_set, &uid, &uid_set, &gid, &gid_set);
    if (rc)
        return rc;

    char clean[512];
    size_t tl = strlen(target);
    while (tl > 1 && target[tl - 1] == '/')
        --tl;
    memcpy(clean, target, tl);
    clean[tl] = 0;

    for (unsigned i = 0; i < dp_mount_count; ++i) {
        struct dp_mount *m = &dp_mounts[i];
        if (m->active && !strcmp(m->target, clean)) {
            if (m->fs != tree)
                return -DP_EBUSY;
            m->flags = flags;
            if ((flags & 32UL) || perms_set || uid_set || gid_set)
                return dp_root_set_meta(tree, perms, perms_set, uid, uid_set, gid, gid_set);
            return 0;
        }
    }
    if (dp_mount_count >= DP_MAX_MOUNTS)
        return -DP_ENOSPC;
    atomic_fetch_or_explicit(&dp_state->prefixes, dp_prefix(clean) | dp_prefix("/sys"),
                             memory_order_release);
    struct dp_mount *m = &dp_mounts[dp_mount_count++];
    memset(m, 0, sizeof *m);
    m->active = 1;
    m->fs = tree;
    memcpy(m->target, clean, tl + 1);
    m->flags = flags;
    if (perms_set || uid_set || gid_set)
        return dp_root_set_meta(tree, perms, perms_set, uid, uid_set, gid, gid_set);
    return 0;
}

int debug_pseudo_umount(const char *target, unsigned long flags) {
    if (!dp_possible(target))
        return -DP_ENOSYS;
    DP_GUARD();
    (void)flags;
    if (!target)
        return -DP_ENOSYS;
    for (unsigned i = 0; i < dp_mount_count; ++i) {
        struct dp_mount *m = &dp_mounts[i];
        if (!m->active || strcmp(m->target, target))
            continue;
        m->active = 0;
        if (i + 1 < dp_mount_count)
            memmove(m, m + 1, (dp_mount_count - i - 1) * sizeof *m);
        --dp_mount_count;
        return 0;
    }
    return -DP_ENOSYS;
}

struct dp_sb {
    char *p;
    size_t len, cap;
    int oom;
};

static void dp_sb_put(struct dp_sb *b, const char *s, size_t n) {
    if (b->oom)
        return;
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 512;
        while (nc < b->len + n + 1)
            nc *= 2;
        char *np = (char *)realloc(b->p, nc);
        if (!np) {
            b->oom = 1;
            return;
        }
        b->p = np;
        b->cap = nc;
    }
    if (n)
        memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = 0;
}

static void dp_sb_str(struct dp_sb *b, const char *s) {
    dp_sb_put(b, s, strlen(s));
}

static char *dp_sb_done(struct dp_sb *b, size_t *len_out) {
    char *p = b->p;
    *len_out = b->p ? b->len : 0;
    if (!p)
        p = dp_strndup0("", 0);
    b->p = NULL;
    b->len = b->cap = 0;
    return p;
}

static int dp_is_event_dir(const struct dp_inode *in) {
    if (!in || in->kind != DP_N_DIR || !dp_events_dir || !in->ino_parent)
        return 0;
    struct dp_inode *parent = dp_find_ino(in->ino_parent);
    return parent && parent->ino_parent == dp_events_dir->ino && parent != dp_events_dir;
}

static void dp_enable_dir_set(struct dp_inode *dir, int val) {
    for (size_t i = 0; i < dp_inode_count; ++i) {
        struct dp_inode *c = &dp_inodes[i];
        if (!c->active || c->ino_parent != dir->ino)
            continue;
        if (c->kind == DP_N_DIR)
            dp_enable_dir_set(c, val);
        else if (c->kind == DP_N_EVENT_ENABLE)
            c->val = val;
    }
}

static void dp_event_enable_collect(const struct dp_inode *dir, int *count, int *on) {
    for (size_t i = 0; i < dp_inode_count; ++i) {
        struct dp_inode *c = &dp_inodes[i];
        if (!c->active || c->ino_parent != dir->ino)
            continue;
        if (c->kind == DP_N_DIR)
            dp_event_enable_collect(c, count, on);
        else if (c->kind == DP_N_EVENT_ENABLE && !strcmp(c->name, "enable")) {
            ++*count;
            *on += c->val != 0;
        }
    }
}

static int dp_event_enable_state(const struct dp_inode *in) {
    struct dp_inode *parent = in->ino_parent ? dp_find_ino(in->ino_parent) : NULL;
    if (parent && dp_is_event_dir(parent))
        return in->val != 0 ? 1 : 0;
    if (!parent)
        return in->val != 0 ? 1 : 0;
    int count = 0, on = 0;
    dp_event_enable_collect(parent, &count, &on);
    if (!count)
        return in->val != 0 ? 1 : 0;
    if (on == 0)
        return 0;
    if (on == count)
        return 1;
    return -1; // mixed -> "X"
}

static void dp_capture_snapshot(void) {
    size_t len = 0;
    char *s = dp_render_trace(&len);
    if (s && len < sizeof dp_snapshot_text) {
        memcpy(dp_snapshot_text, s, len + 1);
        dp_snapshot_len = len;
    }
    free(s);
}

static char *dp_generate(const struct dp_inode *in, size_t *len_out) {
    char tmp[1024];
    size_t l = 0;
    *len_out = 0;
    tmp[0] = 0;
    switch (in->kind) {
    case DP_N_TRACE:
    case DP_N_PERCPU_TRACE:
        return dp_render_trace(len_out);
    case DP_N_TRACE_ON:
        l = 2;
        memcpy(tmp, dp_tracing_on ? "1\n" : "0\n", 2);
        break;
    case DP_N_CUR_TRACER:
        l = (size_t)snprintf(tmp, sizeof tmp, "%s\n", dp_tracer ? "function" : "nop");
        break;
    case DP_N_AVAIL_TRACERS:
        l = (size_t)snprintf(tmp, sizeof tmp, "nop function\n");
        break;
    case DP_N_BUF_SIZE:
        l = (size_t)snprintf(tmp, sizeof tmp, "%u\n", dp_buffer_kb);
        break;
    case DP_N_PERCPU_BUF_SIZE:
        l = (size_t)snprintf(tmp, sizeof tmp, "%u\n", in->val >= 0 ? (unsigned)in->val : dp_buffer_kb);
        break;
    case DP_N_CLOCK: {
        for (unsigned i = 0; i < sizeof dp_clock_names / sizeof dp_clock_names[0]; ++i) {
            int n = snprintf(tmp + l, l < sizeof tmp ? sizeof tmp - l : 0, "%s%s%s%s",
                             i ? " " : "", i == dp_clock_sel ? "[" : "",
                             dp_clock_names[i], i == dp_clock_sel ? "]" : "");
            if (n > 0)
                l += (size_t)n;
        }
        if (l < sizeof tmp)
            tmp[l++] = '\n';
        break;
    }
    case DP_N_AVAIL_EVENTS:
    case DP_N_SET_EVENT: {
        struct dp_sb b = {0};
        for (size_t i = 0; dp_events_dir && i < dp_inode_count; ++i) {
            struct dp_inode *ev = &dp_inodes[i];
            if (!ev->active || !dp_is_event_dir(ev))
                continue;
            struct dp_inode *group = dp_find_ino(ev->ino_parent);
            if (!group)
                continue;
            if (in->kind == DP_N_SET_EVENT) {
                struct dp_inode *en = dp_find_child(ev->ino, "enable");
                if (!en || !en->val)
                    continue;
            }
            dp_sb_str(&b, group->name);
            dp_sb_put(&b, ":", 1);
            dp_sb_str(&b, ev->name);
            dp_sb_put(&b, "\n", 1);
        }
        if (b.oom) {
            free(b.p);
            return NULL;
        }
        return dp_sb_done(&b, len_out);
    }
    case DP_N_TEXT:
    case DP_N_FILTER:
    case DP_N_KPROBE_EVENTS:
    case DP_N_UPROBE_EVENTS: {
        const char *s = dp_text(in) ? dp_text(in) : (in->kind == DP_N_FILTER ? "none\n" : "");
        l = strlen(s);
        *len_out = l;
        return dp_strndup0(s, l);
    }
    case DP_N_SNAPSHOT:
    case DP_N_PERCPU_SNAPSHOT:
        if (dp_snapshot_len) {
            l = dp_snapshot_len;
            *len_out = l;
            return dp_strndup0(dp_snapshot_text, l);
        }
        return dp_render_trace(len_out);
    case DP_N_SAVED_CMDLINES: {
        unsigned pid = 0, uid = 0, gid = 0;
        guest_ids(&pid, &uid, &gid);
        (void)uid;
        (void)gid;
        l = (size_t)snprintf(tmp, sizeof tmp, "1 init\n%u guest\n", pid);
        break;
    }
    case DP_N_SAVED_CMDLINES_SIZE:
        l = (size_t)snprintf(tmp, sizeof tmp, "%u\n", in->val > 0 ? (unsigned)in->val : 4096u);
        break;
    case DP_N_AVAIL_FILTER_FUNCS:
        l = sizeof dp_filter_funcs_text - 1;
        *len_out = l;
        return dp_strndup0(dp_filter_funcs_text, l);
    case DP_N_OPT_BOOL:
        l = 2;
        memcpy(tmp, in->val ? "1\n" : "0\n", 2);
        break;
    case DP_N_EVENT_ENABLE: {
        int st = dp_event_enable_state(in);
        l = 2;
        memcpy(tmp, st < 0 ? "X\n" : st ? "1\n" : "0\n", 2);
        break;
    }
    case DP_N_EVENT_ID:
        l = (size_t)snprintf(tmp, sizeof tmp, "%u\n", (in->ino & 0xffffu) + 100u);
        break;
    case DP_N_EVENT_FORMAT: {
        struct dp_inode *ev = in->ino_parent ? dp_find_ino(in->ino_parent) : NULL;
        const char *ename = ev ? ev->name : "print";
        unsigned id = ev ? (ev->ino & 0xffffu) + 100u : 5u;
        int n = snprintf(tmp, sizeof tmp,
                         "name: %s\nID: %u\nformat:\n"
                         "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
                         "\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n"
                         "\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n"
                         "\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n"
                         "\tfield:char buf[];\toffset:8;\tsize:0;\tsigned:0;\n\n"
                         "print fmt: \"%s\", (void *)REC->ip, REC->buf\n",
                         ename, id, "%s: %s");
        if (n < 0)
            return NULL;
        l = (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1;
        *len_out = l;
        return dp_strndup0(tmp, l);
    }
    case DP_N_HEADER_PAGE:
        l = sizeof dp_header_page_text - 1;
        *len_out = l;
        return dp_strndup0(dp_header_page_text, l);
    default:
        return NULL;
    }
    if (l >= sizeof tmp)
        l = sizeof tmp - 1;
    *len_out = l;
    return dp_strndup0(tmp, l);
}

static void dp_open_drop_snap(struct dp_open *o) {
    free(o->snap);
    o->snap = NULL;
    o->snap_len = 0;
    o->node.size = 0;
}

static int dp_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static const char *dp_trim_span(const char *s, size_t n, size_t *tlen) {
    while (n && dp_is_space(*s)) {
        ++s;
        --n;
    }
    while (n && dp_is_space(s[n - 1]))
        --n;
    *tlen = n;
    return s;
}

static int dp_parse_bool_text(const char *s, size_t n, int *out) {
    size_t tl = 0;
    const char *t = dp_trim_span(s, n, &tl);
    if (tl == 1 && (t[0] == '0' || t[0] == '1')) {
        *out = t[0] == '1';
        return 0;
    }
    return -DP_EINVAL;
}

static int dp_parse_trim_uint(const char *s, size_t n, uint32_t max, uint32_t *out) {
    size_t tl = 0;
    const char *t = dp_trim_span(s, n, &tl);
    if (!tl)
        return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < tl; ++i) {
        if (t[i] < '0' || t[i] > '9')
            return -1;
        v = v * 10 + (unsigned)(t[i] - '0');
        if (v > max)
            return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int dp_set_event_tokens(const char *buf, size_t n) {
    size_t i = 0;
    while (i < n) {
        while (i < n && dp_is_space(buf[i]))
            ++i;
        if (i >= n)
            break;
        size_t start = i;
        while (i < n && !dp_is_space(buf[i]))
            ++i;
        size_t tl = i - start;
        char tok[128];
        if (!tl || tl >= sizeof tok)
            return -DP_EINVAL;
        memcpy(tok, buf + start, tl);
        tok[tl] = 0;
        int dis = tok[0] == '!';
        const char *pat = dis ? tok + 1 : tok;
        const char *colon = strchr(pat, ':');
        char g[64], e[64];
        if (colon) {
            size_t gl = (size_t)(colon - pat), el = strlen(colon + 1);
            if (!gl || gl >= sizeof g || !el || el >= sizeof e)
                return -DP_EINVAL;
            memcpy(g, pat, gl);
            g[gl] = 0;
            memcpy(e, colon + 1, el + 1);
        } else {
            snprintf(g, sizeof g, "%s", pat);
            snprintf(e, sizeof e, "*");
        }
        for (size_t k = 0; dp_events_dir && k < dp_inode_count; ++k) {
            struct dp_inode *ev = &dp_inodes[k];
            if (!ev->active || !dp_is_event_dir(ev))
                continue;
            struct dp_inode *group = dp_find_ino(ev->ino_parent);
            if (!group)
                continue;
            int gm = !strcmp(g, "*") || !strcmp(g, group->name);
            int em = !strcmp(e, "*") || !strcmp(e, ev->name);
            if (gm && em) {
                struct dp_inode *en = dp_find_child(ev->ino, "enable");
                if (en)
                    en->val = dis ? 0 : 1;
            }
        }
    }
    return 0;
}

static long dp_handle_write(struct dp_open *o, struct dp_inode *in, unsigned dfd, uint64_t *x) {
    size_t len = (size_t)x[2];
    if ((handles[dfd].flags & DP_O_PATH) || !(handles[dfd].flags & DP_O_ACCMODE))
        return -DP_EBADF;
    int tree = DP_FS_NONE;
    const char *rel;
    unsigned long mflags = 0;
    if (dp_path_map(o->path, &tree, &rel, &mflags) && (mflags & DP_M_RDONLY))
        return -DP_EROFS;
    if (!len)
        return 0;

    switch (in->kind) {
    case DP_N_TRACE:
    case DP_N_PERCPU_TRACE:
        dp_trace_clear_ring();
        dp_open_drop_snap(o);
        return (long)len;
    case DP_N_TRACE_MARKER: {
        size_t done = 0;
        char ubuf[8192];
        while (done < len) {
            size_t chunk = len - done < sizeof ubuf ? len - done : sizeof ubuf;
            if (__arch_copy_from_user(ubuf, (const void *)(uintptr_t)(x[1] + done), chunk))
                return done ? (long)done : -DP_EFAULT;
            size_t ul = chunk;
            while (ul && (ubuf[ul - 1] == '\n' || ubuf[ul - 1] == '\r'))
                --ul;
#ifdef FL_RS_MARKER
            size_t line_start = 0;
            for (size_t pos = 0; pos < chunk; ++pos) {
                if (ubuf[pos] != '\n' && pos + 1 < chunk)
                    continue;
                size_t line_end = ubuf[pos] == '\n' ? pos : pos + 1;
                while (line_end > line_start && ubuf[line_end - 1] == '\r')
                    --line_end;
                if (line_end > line_start)
                    rs_marker(ubuf + line_start, line_end - line_start);
                line_start = pos + 1;
            }
#endif
            if (dp_tracing_on && ul) {
                if (dp_trace_append_tagged("tracing_mark_write", ubuf, ul))
                    return done ? (long)done : -DP_ENOMEM;
            }
            done += chunk;
        }
        return (long)len;
    }
    default:
        break;
    }

    char buf[512];
    size_t cap = len < sizeof buf ? len : sizeof buf - 1;
    if (cap && __arch_copy_from_user(buf, (const void *)(uintptr_t)x[1], cap))
        return -DP_EFAULT;
    buf[cap] = 0;

    int bv = 0;
    switch (in->kind) {
    case DP_N_TRACE_ON:
        if (dp_parse_bool_text(buf, cap, &bv))
            return -DP_EINVAL;
        dp_tracing_on = bv;
        dp_open_drop_snap(o);
        return (long)len;
    case DP_N_OPT_BOOL:
        if (dp_parse_bool_text(buf, cap, &bv))
            return -DP_EINVAL;
        in->val = bv;
        dp_open_drop_snap(o);
        return (long)len;
    case DP_N_EVENT_ENABLE: {
        if (dp_parse_bool_text(buf, cap, &bv))
            return -DP_EINVAL;
        struct dp_inode *parent = in->ino_parent ? dp_find_ino(in->ino_parent) : NULL;
        if (parent && !dp_is_event_dir(parent)) {
            dp_enable_dir_set(parent, bv);
        }
        in->val = bv;
        in->state_written = 1;
        dp_open_drop_snap(o);
        return (long)len;
    }
    case DP_N_CUR_TRACER: {
        size_t tl = 0;
        const char *t = dp_trim_span(buf, cap, &tl);
        if (tl == 3 && !memcmp(t, "nop", 3))
            dp_tracer = 0;
        else if (tl == 8 && !memcmp(t, "function", 8))
            dp_tracer = 1;
        else
            return -DP_EINVAL;
        dp_open_drop_snap(o);
        return (long)len;
    }
    case DP_N_BUF_SIZE:
    case DP_N_PERCPU_BUF_SIZE: {
        uint32_t kb = 0;
        if (dp_parse_trim_uint(buf, cap, 100000000u, &kb) || !kb)
            return -DP_EINVAL;
        if (kb > DP_MAX_BUFFER_KB)
            kb = DP_MAX_BUFFER_KB;
        if (dp_trace_resize(kb))
            return -DP_ENOMEM;
        if (in->kind == DP_N_PERCPU_BUF_SIZE) {
            in->val = kb;
        } else {
            for (size_t i = 0; i < dp_inode_count; ++i)
                if (dp_inodes[i].kind == DP_N_PERCPU_BUF_SIZE)
                    dp_inodes[i].val = -1;
        }
        dp_open_drop_snap(o);
        return (long)len;
    }
    case DP_N_CLOCK: {
        size_t tl = 0;
        const char *t = dp_trim_span(buf, cap, &tl);
        if (tl >= 2 && t[0] == '[' && t[tl - 1] == ']') {
            ++t;
            tl -= 2;
        }
        for (unsigned i = 0; i < sizeof dp_clock_names / sizeof dp_clock_names[0]; ++i)
            if (strlen(dp_clock_names[i]) == tl && !memcmp(t, dp_clock_names[i], tl)) {
                dp_clock_sel = i;
                dp_open_drop_snap(o);
                return (long)len;
            }
        return -DP_EINVAL;
    }
    case DP_N_SAVED_CMDLINES_SIZE: {
        uint32_t v = 0;
        if (dp_parse_trim_uint(buf, cap, 1u << 20, &v) || !v)
            return -DP_EINVAL;
        in->val = v;
        dp_open_drop_snap(o);
        return (long)len;
    }
    case DP_N_SNAPSHOT:
    case DP_N_PERCPU_SNAPSHOT:
        dp_capture_snapshot();
        dp_open_drop_snap(o);
        return (long)len;
    case DP_N_TEXT:
    case DP_N_FILTER: {
        char *umem = (char *)malloc(len + 1);
        if (!umem)
            return -DP_ENOMEM;
        if (__arch_copy_from_user(umem, (const void *)(uintptr_t)x[1], len)) {
            free(umem);
            return -DP_EFAULT;
        }
        umem[len] = 0;
        int rc = dp_set_text(in, umem, len, 0);
        free(umem);
        if (rc)
            return rc;
        dp_open_drop_snap(o);
        return (long)len;
    }
    case DP_N_KPROBE_EVENTS:
    case DP_N_UPROBE_EVENTS: {
        char *umem = (char *)malloc(len + 2);
        if (!umem)
            return -DP_ENOMEM;
        if (__arch_copy_from_user(umem, (const void *)(uintptr_t)x[1], len)) {
            free(umem);
            return -DP_EFAULT;
        }
        umem[len] = 0;
        size_t add = len;
        if (add && umem[add - 1] != '\n') {
            umem[add++] = '\n';
            umem[add] = 0;
        }
        int rc = dp_set_text(in, umem, add, 1);
        free(umem);
        if (rc)
            return rc;
        dp_open_drop_snap(o);
        return (long)len;
    }
    case DP_N_SET_EVENT: {
        char *umem = (char *)malloc(len + 1);
        if (!umem)
            return -DP_ENOMEM;
        if (__arch_copy_from_user(umem, (const void *)(uintptr_t)x[1], len)) {
            free(umem);
            return -DP_EFAULT;
        }
        umem[len] = 0;
        int rc = dp_set_event_tokens(umem, len);
        free(umem);
        if (rc)
            return rc;
        dp_open_drop_snap(o);
        return (long)len;
    }
    default:
        return -DP_EINVAL;
    }
}

static size_t dp_pstore_sorted_recs(struct dp_ps_rec *out) {
    dp_lock(&dp_ps_lock);
    size_t n = 0;
    if (!dp_pstore_ensure_locked() &&
        zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK) {
        for (unsigned i = 0; i < DP_PS_MAX_RECS; ++i)
            if (dp_ps_scratch.recs[i].used) {
                size_t j = n++;
                while (j > 0 && out[j - 1].ino > dp_ps_scratch.recs[i].ino) {
                    out[j] = out[j - 1];
                    --j;
                }
                out[j] = dp_ps_scratch.recs[i];
            }
    }
    dp_unlock(&dp_ps_lock);
    return n;
}

static size_t dp_dir_child_count(struct dp_inode *in) {
    size_t n = 0;
    for (size_t i = 0; i < dp_inode_count; ++i)
        if (dp_inodes[i].active && dp_inodes[i].ino_parent == in->ino)
            ++n;
    if (in == dp_debug_root)
        ++n;
    return n;
}

static int dp_dir_child_at(struct dp_inode *in, size_t cidx, uint64_t *ino,
                           unsigned *type, char name_out[128]) {
    if (in == dp_debug_root) {
        if (!cidx) {
            *ino = dp_trace_root ? dp_trace_root->ino : in->ino;
            *type = 4;
            strcpy(name_out, "tracing");
            return 1;
        }
        --cidx;
    }
    for (size_t i = 0; i < dp_inode_count; ++i) {
        struct dp_inode *c = &dp_inodes[i];
        if (!c->active || c->ino_parent != in->ino)
            continue;
        if (cidx--)
            continue;
        *ino = c->ino;
        *type = c->mode >> 12;
        snprintf(name_out, 128, "%s", c->name);
        return 1;
    }
    return 0;
}

struct dp_dirent_hdr {
    uint64_t ino;
    int64_t off;
    uint16_t reclen;
    unsigned char type;
    char name[128];
};

static long dp_do_getdents(struct dp_open *o, struct dp_inode *in, unsigned dfd, uint64_t *x) {
    if (handles[dfd].flags & DP_O_PATH)
        return -DP_EBADF;
    int is_ps = o->kind == DP_N_PS_DIR;
    size_t child_count;
    struct dp_ps_rec *recs = NULL;
    if (is_ps) {
        recs = (struct dp_ps_rec *)malloc(DP_PS_MAX_RECS * sizeof(*recs));
        if (!recs)
            return -DP_ENOMEM;
        child_count = dp_pstore_sorted_recs(recs);
    } else {
        child_count = dp_dir_child_count(in);
    }
    size_t total = child_count + 2;
    size_t pos = handles[dfd].pos;
    size_t used = 0;
    for (size_t idx = pos; idx < total; ++idx) {
        uint64_t ino = in ? in->ino : 1u;
        unsigned type = 4;
        char name[128];
        if (idx == 0) {
            strcpy(name, ".");
            if (is_ps)
                ino = 1;
        } else if (idx == 1) {
            strcpy(name, "..");
            if (!is_ps && in && in->ino_parent)
                ino = in->ino_parent;
            if (is_ps)
                ino = 1;
        } else if (is_ps) {
            snprintf(name, sizeof name, "%s", recs[idx - 2].name);
            ino = recs[idx - 2].ino;
            type = 8;
        } else {
            if (!dp_dir_child_at(in, idx - 2, &ino, &type, name))
                break;
        }
        struct dp_dirent_hdr d;
        memset(&d, 0, sizeof d);
        d.ino = ino;
        d.off = (int64_t)(idx + 1);
        size_t reclen = (19u + strlen(name) + 1u + 7u) & ~7u;
        if (reclen > sizeof d)
            reclen = sizeof d;
        d.reclen = (uint16_t)reclen;
        d.type = (unsigned char)type;
        memcpy(d.name, name, strlen(name) + 1);
        if (reclen > x[2] - used)
            break;
        if (copyout((long)(x[1] + used), &d, reclen) < 0) {
            free(recs);
            return used ? (long)used : -DP_EFAULT;
        }
        handles[dfd].pos = (size_t)d.off;
        used += reclen;
    }
    free(recs);
    return (long)used;
}

static void dp_stat_fill(uint64_t st[16], uint64_t dev, uint32_t ino, uint32_t mode,
                         uint32_t uid, uint32_t gid, uint64_t size) {
    memset(st, 0, sizeof(uint64_t) * 16);
    st[0] = dev;
    st[1] = ino;
    st[2] = (uint64_t)mode | ((mode >> 12) == 4 ? 2ULL << 32 : 1ULL << 32);
    st[3] = (uint64_t)uid | ((uint64_t)gid << 32);
    st[6] = size;
    st[7] = 4096;
    st[8] = (size + 511) / 512;
}

static long dp_trace_pipe_read(struct dp_open *o, int fd, unsigned dfd, long nr, uint64_t *x) {
    if (nr == FL_pread64)
        return -DP_ESPIPE;
    size_t count = (size_t)x[2];
    if (!count)
        return 0;
    size_t outcap = count < 65536u ? count : 65536u;
    for (unsigned attempt = 0;; ++attempt) {
        dp_lock(&dp_trace_lock);
        char *out = (char *)malloc(outcap);
        if (!out) {
            dp_unlock(&dp_trace_lock);
            return -DP_ENOMEM;
        }
        size_t available = dp_ring_bytes - dp_state->pipe_sub;
        size_t used = available < outcap ? available : outcap;
        if (used) {
            dp_trace_copy(out, dp_state->pipe_sub, used);
            int bad = __arch_copy_to_user((void *)(uintptr_t)x[1], out, used) != 0;
            if (!bad) {
                // Linux trace_pipe consumes records globally. Commit only
                // after a successful copy, including the partial first line.
                size_t consumed = dp_state->pipe_sub + used;
                while (dp_count && consumed >= dp_state->lengths[dp_head]) {
                    consumed -= dp_state->lengths[dp_head];
                    dp_trace_pop();
                }
                dp_state->pipe_sub = consumed;
            }
            int caught = dp_count == 0;
            dp_unlock(&dp_trace_lock);
            free(out);
            if (bad)
                return -DP_EFAULT;
            if (caught && fd >= 0 && (unsigned)fd < MAXFD && handles[fd].event)
                zx_object_signal(handles[fd].event, ZX_USER_SIGNAL_0, 0);
            return (long)used;
        }
        free(out);
        dp_unlock(&dp_trace_lock);
        int nonblock = (handles[dfd].flags & DP_O_NONBLOCK) != 0;
        if (nonblock || !(dfd < MAXFD && handles[dfd].event) || attempt >= 4)
            return -DP_EAGAIN;
        zx_signals_t observed = 0;
        zx_handle_t wait_event;
        if (zx_handle_duplicate(handles[dfd].event, ZX_RIGHT_SAME_RIGHTS, &wait_event))
            return -DP_EBADF;
        unsigned depth = dp_depth;
        dp_depth = 1;
        dp_leave(NULL);
        guest_wait_unlock();
        zx_object_wait_one(wait_event, ZX_USER_SIGNAL_0,
                           zx_clock_get_monotonic() + 1000000000LL, &observed);
        zx_handle_close(wait_event);
        guest_wait_lock();
        dp_acquire();
        dp_depth = depth;
        if (handles[dfd].file != (const struct file *)o)
            return -DP_EBADF;
    }
}

static int dp_pstore_update_meta(uint32_t rec_ino, int is_root, int is_chmod, uint32_t a, uint32_t b) {
    dp_lock(&dp_ps_lock);
    int rc = -DP_ENOENT;
    if (!dp_pstore_ensure_locked() &&
        zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK) {
        if (is_root) {
            if (is_chmod)
                dp_ps_scratch.root_mode = (dp_ps_scratch.root_mode & 0170000u) | (a & 07777u);
            else {
                if (a != (uint32_t)-1)
                    dp_ps_scratch.root_uid = a;
                if (b != (uint32_t)-1)
                    dp_ps_scratch.root_gid = b;
            }
            rc = zx_vmo_write(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK ? 0 : -DP_EIO;
        } else {
            for (unsigned i = 0; i < DP_PS_MAX_RECS; ++i) {
                struct dp_ps_rec *r = &dp_ps_scratch.recs[i];
                if (!r->used || r->ino != rec_ino)
                    continue;
                if (is_chmod)
                    r->mode = (r->mode & 0170000u) | (a & 07777u);
                else {
                    if (a != (uint32_t)-1)
                        r->uid = a;
                    if (b != (uint32_t)-1)
                        r->gid = b;
                }
                rc = zx_vmo_write(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK ? 0 : -DP_EIO;
                break;
            }
        }
    }
    dp_unlock(&dp_ps_lock);
    return rc;
}

long debug_pseudo_fd(const struct file *file, int fd, long nr, uint64_t *x) {
    if (!dp_state)
        return -DP_ENOSYS;
    DP_GUARD();
    if (!debug_pseudo_node_is(file))
        return -DP_ENOSYS;
    if (fd < 0 || (unsigned)fd >= MAXFD || !x)
        return -DP_EBADF;
    struct dp_open *o = (struct dp_open *)file;
    unsigned dfd = description(fd);
    if (dfd >= MAXFD)
        dfd = (unsigned)fd;

    if (nr == FL_fstat) {
        uint64_t st[16];
        uint64_t size = o->node.size;
        uint32_t mode = o->mode, uid = o->uid, gid = o->gid, ino = o->ino;
        if (o->fs != DP_FS_PSTORE) {
            struct dp_inode *in = o->ino ? dp_find_ino(o->ino) : NULL;
            if (in) {
                o->mode = mode = in->mode;
                o->uid = uid = in->uid;
                o->gid = gid = in->gid;
                o->node.mode = mode;
                if (in->kind != DP_N_DIR && (!o->snap || handles[dfd].pos == 0)) {
                    size_t nl = 0;
                    char *ns = dp_generate(in, &nl);
                    if (ns) {
                        free(o->snap);
                        o->snap = ns;
                        o->snap_len = nl;
                        o->node.size = nl;
                    }
                }
            }
        }
        if ((mode >> 12) == 4)
            size = 0;
        else if (o->fs != DP_FS_PSTORE)
            size = o->snap ? o->snap_len : o->node.size;
        dp_stat_fill(st, 0x700u + (unsigned)o->fs, ino, mode, uid, gid, size);
        return copyout((long)x[1], st, sizeof st) < 0 ? -DP_EFAULT : 0;
    }
    if (nr == FL_lseek) {
        if (o->kind == DP_N_TRACE_PIPE)
            return -DP_ESPIPE;
        long off = (long)x[1];
        uint64_t whence = x[2];
        if ((o->mode >> 12) == 4) {
            if (whence != 0 || off < 0)
                return -DP_EINVAL;
            handles[dfd].pos = (size_t)off;
            return off;
        }
        size_t cur_size = o->snap ? o->snap_len : o->node.size;
        if (whence == 2 && !o->snap && o->fs != DP_FS_PSTORE && o->ino) {
            struct dp_inode *in = dp_find_ino(o->ino);
            if (in) {
                size_t l = 0;
                char *tmp = dp_generate(in, &l);
                free(tmp);
                if (tmp || !l)
                    cur_size = l;
            }
        }
        long base = whence == 0 ? 0 : whence == 1 ? (long)handles[dfd].pos : (long)(int64_t)cur_size;
        if (whence > 2 || __builtin_add_overflow(base, off, &base) || base < 0)
            return -DP_EINVAL;
        handles[dfd].pos = (size_t)base;
        if (whence == 0 && base == 0)
            dp_open_drop_snap(o);
        return base;
    }
    if (nr == FL_ioctl)
        return -DP_ENOTTY;
    if (nr == FL_readv || nr == FL_writev || nr == FL_preadv || nr == FL_pwritev) {
        uint64_t iovcnt = x[2];
        if (iovcnt > 1024)
            return -DP_EINVAL;
        int positioned = nr == FL_preadv || nr == FL_pwritev;
        int reading = nr == FL_readv || nr == FL_preadv;
        uint64_t start = positioned ? x[3] : 0;
        if (positioned && (int64_t)start < 0)
            return -DP_EINVAL;
        long op = positioned ? (reading ? FL_pread64 : FL_pwrite64) : (reading ? FL_read : FL_write);
        size_t done = 0;
        for (uint64_t i = 0; i < iovcnt; ++i) {
            uint64_t vec[2] = {0, 0};
            if (__arch_copy_from_user(vec, (const void *)(uintptr_t)(x[1] + i * 16), sizeof vec))
                return done ? (long)done : -DP_EFAULT;
            if (!vec[1])
                continue;
            uint64_t sub[6] = {(uint64_t)fd, vec[0], vec[1], positioned ? start + done : 0, 0, 0};
            long rc = debug_pseudo_fd(file, fd, op, sub);
            if (rc < 0)
                return done ? (long)done : rc;
            done += (size_t)rc;
            if ((size_t)rc < vec[1])
                break;
        }
        return (long)done;
    }
    if (nr == FL_fsync || nr == FL_fdatasync)
        return 0;
    if (nr == FL_fallocate)
        return -DP_EOPNOTSUPP;
    if (nr == FL_ftruncate) {
        if (o->kind == DP_N_TRACE || o->kind == DP_N_PERCPU_TRACE) {
            if (!(handles[dfd].flags & DP_O_ACCMODE) || (handles[dfd].flags & DP_O_PATH))
                return -DP_EINVAL;
            dp_trace_clear_ring();
            dp_open_drop_snap(o);
            return 0;
        }
        return -DP_EINVAL;
    }
    if (nr == FL_fchmod || nr == FL_fchown) {
        if (handles[dfd].flags & DP_O_PATH)
            return -DP_EBADF;
        if (o->fs == DP_FS_PSTORE) {
            int is_root = o->kind == DP_N_PS_DIR;
            return dp_pstore_update_meta(o->ino, is_root, nr == FL_fchmod, (uint32_t)x[1], (uint32_t)x[2]);
        }
        struct dp_inode *in = o->ino ? dp_find_ino(o->ino) : NULL;
        if (!in)
            return -DP_EBADF;
        if (nr == FL_fchmod) {
            in->mode = (in->mode & 0170000u) | ((uint32_t)x[1] & 07777u);
            o->mode = o->node.mode = in->mode;
        } else {
            if ((uint32_t)x[1] != (uint32_t)-1)
                in->uid = o->uid = (uint32_t)x[1];
            if ((uint32_t)x[2] != (uint32_t)-1)
                in->gid = o->gid = (uint32_t)x[2];
        }
        return 0;
    }

    if (o->fs == DP_FS_PSTORE) {
        if (o->kind == DP_N_PS_DIR) {
            if (nr == FL_getdents64)
                return dp_do_getdents(o, NULL, dfd, x);
            if (nr == FL_read || nr == FL_pread64)
                return -DP_EISDIR;
            if (nr == FL_write || nr == FL_pwrite64)
                return -DP_EBADF;
            return -DP_ENOSYS;
        }
        if (nr == FL_read || nr == FL_pread64) {
            if ((handles[dfd].flags & DP_O_PATH) || (handles[dfd].flags & DP_O_ACCMODE) == DP_O_WRONLY)
                return -DP_EBADF;
            uint64_t pos = nr == FL_read ? handles[dfd].pos : x[3];
            if ((int64_t)pos < 0)
                return -DP_EINVAL;
            size_t plen = o->snap ? o->snap_len : 0;
            if (pos >= plen || !x[2])
                return 0;
            size_t n = (size_t)x[2] < plen - (size_t)pos ? (size_t)x[2] : plen - (size_t)pos;
            if (__arch_copy_to_user((void *)(uintptr_t)x[1], o->snap + pos, n))
                return -DP_EFAULT;
            if (nr == FL_read)
                handles[dfd].pos += n;
            return (long)n;
        }
        if (nr == FL_write || nr == FL_pwrite64) {
            if ((handles[dfd].flags & DP_O_PATH) || !(handles[dfd].flags & DP_O_ACCMODE))
                return -DP_EBADF;
            return -DP_EINVAL;
        }
        return -DP_ENOSYS;
    }

    struct dp_inode *in = o->ino ? dp_find_ino(o->ino) : NULL;
    if (!in)
        return -DP_EBADF;
    if (in->kind == DP_N_DIR || o->kind == DP_N_DIR) {
        if (nr == FL_getdents64)
            return dp_do_getdents(o, in, dfd, x);
        if (nr == FL_read || nr == FL_pread64)
            return -DP_EISDIR;
        if (nr == FL_write || nr == FL_pwrite64)
            return -DP_EBADF;
        return -DP_ENOSYS;
    }
    if (nr == FL_getdents64)
        return -DP_ENOTDIR;

    if (nr == FL_write || nr == FL_pwrite64)
        return dp_handle_write(o, in, dfd, x);
    if (nr == FL_read || nr == FL_pread64) {
        if ((handles[dfd].flags & DP_O_PATH) || (handles[dfd].flags & DP_O_ACCMODE) == DP_O_WRONLY)
            return -DP_EBADF;
        if (o->kind == DP_N_TRACE_PIPE)
            return dp_trace_pipe_read(o, fd, dfd, nr, x);
        if (in->kind == DP_N_TRACE_MARKER)
            return 0;
        if (!o->snap) {
            size_t nl = 0;
            char *ns = dp_generate(in, &nl);
            if (!ns)
                return -DP_ENOMEM;
            o->snap = ns;
            o->snap_len = nl;
            o->node.size = nl;
        }
        uint64_t pos = nr == FL_read ? handles[dfd].pos : x[3];
        if ((int64_t)pos < 0)
            return -DP_EINVAL;
        if (pos >= o->snap_len || !x[2])
            return 0;
        size_t n = (size_t)x[2] < o->snap_len - (size_t)pos ? (size_t)x[2] : o->snap_len - (size_t)pos;
        if (__arch_copy_to_user((void *)(uintptr_t)x[1], o->snap + (size_t)pos, n))
            return -DP_EFAULT;
        if (nr == FL_read)
            handles[dfd].pos += n;
        return (long)n;
    }
    return -DP_ENOSYS;
}

long debug_pseudo_path(const char *path, long nr, uint64_t *x) {
    if (!dp_possible(path))
        return -DP_ENOSYS;
    DP_GUARD();
    if (!path || !x)
        return -DP_ENOSYS;
    if (nr != FL_openat && nr != FL_newfstatat && nr != FL_faccessat && nr != FL_faccessat2 &&
        nr != FL_mkdirat && nr != FL_readlinkat)
        return -DP_ENOSYS;

    struct dp_lookup lk;
    int rc = dp_lookup_path(path, nr != FL_mkdirat, &lk);
    if (nr == FL_mkdirat) {
        if (rc == -38)
            return -38;
        return rc == 0 ? -DP_EEXIST : -DP_EPERM;
    }
    if (rc)
        return rc;

    if (nr == FL_newfstatat) {
        uint64_t size = 0;
        if (!lk.is_dir) {
            if (lk.tree == DP_FS_PSTORE) {
                size = lk.size;
            } else if (lk.in) {
                size_t l = 0;
                char *s = dp_generate(lk.in, &l);
                free(s);
                size = s ? l : 0;
            }
        }
        uint64_t st[16];
        dp_stat_fill(st, 0x700u + (unsigned)lk.tree, lk.ino, lk.mode, lk.uid, lk.gid, size);
        return copyout((long)x[2], st, sizeof st) < 0 ? -DP_EFAULT : 0;
    }
    if (nr == FL_faccessat || nr == FL_faccessat2) {
        unsigned mode = (unsigned)x[2];
        if (mode & ~7u)
            return -DP_EINVAL;
        if (!mode)
            return 0;
        return dp_perm_check(lk.mode, lk.uid, lk.gid, lk.mflags, lk.is_dir, mode);
    }
    if (nr == FL_readlinkat)
        return -DP_EINVAL; // no symlinks in tracefs/debugfs/pstore

    // FL_openat
    unsigned flags = (unsigned)x[2];
    unsigned acc = flags & DP_O_ACCMODE;
    if (acc == 3)
        return -DP_EINVAL;
    if ((flags & (DP_O_CREAT | DP_O_EXCL)) == (DP_O_CREAT | DP_O_EXCL))
        return -DP_EEXIST;
    if ((flags & DP_O_TMPFILE) == DP_O_TMPFILE)
        return -DP_EOPNOTSUPP;
    if (!lk.is_dir && (flags & DP_O_DIRECTORY))
        return -DP_ENOTDIR;
    if (lk.is_dir && !(flags & DP_O_PATH) && acc != 0)
        return -DP_EISDIR;

    if (!(flags & DP_O_PATH)) {
        unsigned want = acc == 0 ? 4u : acc == 1 ? 2u : 6u;
        int prc = dp_perm_check(lk.mode, lk.uid, lk.gid, lk.mflags, lk.is_dir, want);
        if (prc)
            return prc;
    }

    int is_tf_trace = lk.in && (lk.in->kind == DP_N_TRACE || lk.in->kind == DP_N_PERCPU_TRACE);
    if (is_tf_trace && (flags & DP_O_TRUNC) && acc != 0)
        dp_trace_clear_ring();

    struct dp_open *o = (struct dp_open *)calloc(1, sizeof *o);
    if (!o)
        return -DP_ENOMEM;
    zx_handle_t ev = 0;
    int event_rc = dp_notify && lk.in && lk.in->kind == DP_N_TRACE_PIPE ?
        zx_handle_duplicate(dp_notify, ZX_RIGHT_SAME_RIGHTS, &ev) : zx_event_create(0, &ev);
    if (event_rc != ZX_OK) {
        free(o);
        return -DP_ENOMEM;
    }
    int fd = (int)fd_find(3, 0);
    if (fd < 3 || fd >= MAXFD || (unsigned)fd >= guest_nofile_limit()) {
        zx_handle_close(ev);
        free(o);
        return -DP_EMFILE;
    }
    snprintf(o->path, sizeof o->path, "%s", path);
    o->ino = lk.ino;
    o->mode = o->node.mode = lk.mode;
    o->uid = lk.uid;
    o->gid = lk.gid;
    o->fs = lk.tree;
    o->kind = lk.tree == DP_FS_PSTORE ? (lk.is_dir ? DP_N_PS_DIR : DP_N_PS_FILE) : lk.in->kind;
    o->node.path = o->path;
    o->node.data = &dp_marker;
    o->node.mode = lk.mode;
    o->node.size = 0;

    if (lk.tree == DP_FS_PSTORE && !lk.is_dir) {
        dp_lock(&dp_ps_lock);
        if (!dp_pstore_ensure_locked() &&
            zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK) {
            size_t alloc_n = lk.size ? lk.size : 1;
            char *buf = (char *)malloc(alloc_n);
            if (buf) {
                size_t got = dp_pstore_read_rec_locked(&dp_ps_scratch, &lk.rec, lk.rec_idx, 0, buf, lk.size);
                if (got == (size_t)-1) {
                    free(buf);
                    buf = NULL;
                } else {
                    o->snap = buf;
                    o->snap_len = got;
                    o->node.size = got;
                }
            }
        }
        dp_unlock(&dp_ps_lock);
        if (!o->snap) {
            zx_handle_close(ev);
            free(o);
            return -DP_EIO;
        }
    } else if (is_tf_trace) {
        o->snap = dp_render_trace(&o->snap_len);
        if (!o->snap) {
            zx_handle_close(ev);
            free(o);
            return -DP_ENOMEM;
        }
        o->node.size = o->snap_len;
    } else if (o->kind == DP_N_SNAPSHOT || o->kind == DP_N_PERCPU_SNAPSHOT) {
        dp_capture_snapshot();
    }

    if (o->kind == DP_N_TRACE_PIPE) {
        dp_lock(&dp_trace_lock);
        int unread = dp_count != 0;
        dp_unlock(&dp_trace_lock);
        zx_object_signal(ev, 0, ZX_USER_SIGNAL_1 | (unread ? ZX_USER_SIGNAL_0 : 0));
    } else {
        int can_read = lk.mode & 0444u;
        zx_object_signal(ev, 0, ZX_USER_SIGNAL_1 | (can_read ? ZX_USER_SIGNAL_0 : 0));
    }

    fd_set_file((unsigned)fd, &o->node);
    handles[fd].event = ev;
    handles[fd].pos = 0;
    handles[fd].flags = flags & (DP_O_PATH | DP_O_NONBLOCK | DP_O_ACCMODE | 0x400u);
    handles[fd].cloexec = flags & DP_O_CLOEXEC;
    return fd;
}

void debug_pseudo_close(int fd, const struct file *file) {
    if (!debug_pseudo_node_is(file))
        return;
    for (unsigned i = fd_find(0, 1); i < MAXFD; i = fd_find(i + 1, 1)) {
        if (i == (unsigned)fd)
            continue;
        if (handles[i].file == file)
            return;
    }
    struct dp_open *o = (struct dp_open *)file;
    free(o->snap);
    free(o);
}

int debug_pseudo_chmod_chown(const char *path, long nr, uint64_t *x) {
    if (!dp_possible(path))
        return -DP_ENOSYS;
    DP_GUARD();
    if (!path || !x)
        return -DP_ENOSYS;
    if (nr != FL_fchmodat && nr != FL_fchownat && nr != FL_unlinkat)
        return -DP_ENOSYS;
    struct dp_lookup lk;
    int rc = dp_lookup_path(path, 0, &lk);
    if (rc)
        return rc;

    if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
        return -DP_EINVAL;
    if (nr == FL_unlinkat && (x[2] & ~0x200UL))
        return -DP_EINVAL;

    if (nr == FL_fchmodat || nr == FL_fchownat) {
        int is_chmod = nr == FL_fchmodat;
        uint32_t a = (uint32_t)x[2];
        uint32_t b = is_chmod ? 0 : (uint32_t)x[3];
        if (is_chmod)
            a &= 07777u;
        if (lk.tree == DP_FS_PSTORE)
            return dp_pstore_update_meta(lk.rec.ino, lk.is_root, is_chmod, a, b);
        if (!lk.in)
            return -DP_ENOENT;
        if (is_chmod) {
            lk.in->mode = (lk.in->mode & 0170000u) | (a & 07777u);
        } else {
            if (a != (uint32_t)-1)
                lk.in->uid = a;
            if (b != (uint32_t)-1)
                lk.in->gid = b;
        }
        return 0;
    }

    // FL_unlinkat
    if (lk.tree != DP_FS_PSTORE)
        return -DP_EPERM; // kernfs/tracefs nodes are not user-unlinkable
    if (lk.is_root)
        return -DP_EBUSY;

    dp_lock(&dp_ps_lock);
    int rc2 = -DP_ENOENT;
    if (!dp_pstore_ensure_locked() &&
        zx_vmo_read(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK) {
        for (unsigned i = 0; i < DP_PS_MAX_RECS; ++i) {
            struct dp_ps_rec *r = &dp_ps_scratch.recs[i];
            if (!r->used || r->ino != lk.rec.ino)
                continue;
            uint64_t size = r->size;
            uint32_t is_console = r->is_console;
            memset(r, 0, sizeof *r);
            if (is_console) {
                dp_ps_scratch.console_written = 0;
                for (uint32_t off = 0; off < DP_PS_RING_SIZE; off += 4096)
                    zx_vmo_write(dp_pstore_vmo, dp_ps_zeros, DP_PS_RING_OFF + off, 4096);
            } else if (size) {
                for (uint64_t done = 0; done < size; done += 4096) {
                    size_t chunk = size - done < 4096 ? (size_t)(size - done) : 4096;
                    zx_vmo_write(dp_pstore_vmo, dp_ps_zeros,
                                 DP_PS_DATA_OFF + (uint64_t)i * DP_PS_REC_DATA_SIZE + done, chunk);
                }
            }
            rc2 = zx_vmo_write(dp_pstore_vmo, &dp_ps_scratch, 0, sizeof dp_ps_scratch) == ZX_OK ? 0 : -DP_EIO;
            break;
        }
    }
    dp_unlock(&dp_ps_lock);
    return rc2;
}

void debug_pseudo_trace_event(const char *group, const char *event, const char *message) {
    if (debug_pseudo_start())
        return;
    DP_GUARD();
    if (!group || !event || !message || !*event || !dp_tracing_on)
        return;
    if (dp_events_dir) {
        struct dp_inode *g = dp_find_child(dp_events_dir->ino, group);
        struct dp_inode *ev = g ? dp_find_child(g->ino, event) : NULL;
        struct dp_inode *en = ev ? dp_find_child(ev->ino, "enable") : NULL;
        if (en && en->state_written && !en->val)
            return;
    }
    dp_trace_append_tagged(event, message, strlen(message));
}

struct dp_trace_marker_fork {
    uint32_t ino, kind, mode, uid, gid, fs, reserved[2];
    uint64_t pos;
    char path[512];
};

int debug_pseudo_trace_marker_is(const struct file *file) {
    if (!debug_pseudo_node_is(file))
        return 0;
    return ((const struct dp_open *)file)->kind == DP_N_TRACE_MARKER;
}

int debug_pseudo_trace_marker_export(const struct file *file, struct dp_trace_marker_fork *out) {
    if (!out || !debug_pseudo_trace_marker_is(file))
        return -DP_EINVAL;
    const struct dp_open *o = (const struct dp_open *)file;
    if (!o->path[0] || !memchr(o->path, 0, sizeof o->path))
        return -DP_EINVAL;
    memset(out, 0, sizeof *out);
    out->ino = o->ino;
    out->kind = o->kind;
    out->mode = o->mode;
    out->uid = o->uid;
    out->gid = o->gid;
    out->fs = o->fs;
    out->pos = 0; // the fork transport fills the description position
    strcpy(out->path, o->path);
    return 0;
}

// Restore only an existing trace_marker inode. In particular, do not accept a
// path string as authority to create a new pseudo object. The trace buffer
// itself was attached by debug_pseudo_fork_receive before descriptor restore.
int debug_pseudo_trace_marker_import(unsigned fd, const struct dp_trace_marker_fork *in,
                                     unsigned flags, unsigned cloexec) {
    if (fd >= MAXFD || handles[fd].file || !in || in->kind != DP_N_TRACE_MARKER ||
        in->reserved[0] || in->reserved[1] || in->path[0] != '/' ||
        !memchr(in->path, 0, sizeof in->path) || (in->mode & 0170000u) != 0100000u)
        return -DP_EINVAL;
    DP_GUARD();
    struct dp_lookup lk;
    if (dp_lookup_path(in->path, 0, &lk) || !lk.in || lk.ino != in->ino ||
        lk.in->kind != DP_N_TRACE_MARKER || lk.tree != (int)in->fs)
        return -DP_ENOENT;
    struct dp_open *o = (struct dp_open *)calloc(1, sizeof *o);
    if (!o)
        return -DP_ENOMEM;
    zx_handle_t ev = 0;
    if (zx_event_create(0, &ev)) {
        free(o);
        return -DP_ENOMEM;
    }
    snprintf(o->path, sizeof o->path, "%s", in->path);
    o->ino = in->ino;
    o->kind = DP_N_TRACE_MARKER;
    o->mode = o->node.mode = in->mode;
    o->uid = in->uid;
    o->gid = in->gid;
    o->fs = in->fs;
    o->node.path = o->path;
    o->node.data = &dp_marker;
    o->node.size = 0;
    fd_set_file(fd, &o->node);
    handles[fd].event = ev;
    handles[fd].pos = in->pos;
    handles[fd].flags = flags;
    handles[fd].cloexec = !!cloexec;
    zx_object_signal(ev, 0, ZX_USER_SIGNAL_1 | ((in->mode & 0444u) ? ZX_USER_SIGNAL_0 : 0));
    return 0;
}

void debug_pseudo_reset_state(void) {
    if (dp_pstore_vmo) {
        zx_handle_close(dp_pstore_vmo);
        dp_pstore_vmo = 0;
    }
    if (dp_notify) {
        zx_handle_close(dp_notify);
        dp_notify = 0;
    }
#ifdef __Fuchsia__
    if (dp_state) {
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)dp_state, DP_STATE_BYTES);
        zx_handle_close(dp_state_vmo);
        dp_state_vmo = 0;
    }
#else
    free(dp_state);
#endif
    dp_state = NULL;
}

#ifdef __Fuchsia__
// Transfer supervisor state on the existing fork stream, independent of
// the guest descriptor table and the process startup handle budget.
int debug_pseudo_fork_send(zx_handle_t channel) {
    if (debug_pseudo_start())
        return -DP_ENOMEM;
    zx_handle_t parts[3] = {0, 0, debug_pseudo_pstore_vmo_dup()};
    if (!parts[2])
        return -DP_ENOMEM;
    if (zx_handle_duplicate(dp_state_vmo, ZX_RIGHT_SAME_RIGHTS, &parts[0]) ||
        zx_handle_duplicate(dp_notify, ZX_RIGHT_SAME_RIGHTS, &parts[1])) {
        if (parts[0])
            zx_handle_close(parts[0]);
        zx_handle_close(parts[2]);
        return -DP_EIO;
    }
    return zx_channel_write(channel, 0, NULL, 0, parts, 3);
}

int debug_pseudo_fork_receive(zx_handle_t channel) {
    zx_handle_t parts[3];
    uint32_t count = 0;
    if (zx_channel_read(channel, 0, NULL, parts, 0, 3, NULL, &count))
        return -DP_EIO;
    struct dp_superblock *incoming = count == 3 ? dp_map_state(parts[0]) : NULL;
    if (!incoming) {
        zx_handle_close_many(parts, count);
        return -DP_EIO;
    }
    debug_pseudo_reset_state();
    dp_state_vmo = parts[0];
    dp_notify = parts[1];
    dp_pstore_vmo = parts[2];
    dp_state = incoming;
    return 0;
}
#endif
