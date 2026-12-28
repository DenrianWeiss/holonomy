#include <pthread.h>
#include <stdatomic.h>
#include <threads.h>
#include <zircon/process.h>
#include <zircon/syscalls/debug.h>
#include <zircon/syscalls/object.h>
#include "../zircon-pal/include/liblinux/stall-diag.h"

static struct {
    void *kernel;
    zx_handle_t worker;
    atomic_uint entered, exited, queued, completed;
    atomic_int result;
    atomic_llong shrink_ns, balance_ns;
    atomic_ulong dirty, threshold, wb_dirty, wb_threshold, rate;
    atomic_long pause;
    atomic_uint balance_seq;
    struct journal_sample {
        atomic_uintptr_t key;
        atomic_ullong event;
        atomic_llong at;
    } journals[4];
} volume_trace;

static void volume_balance(void *data, void *wb, unsigned long threshold, unsigned long background,
                           unsigned long dirty, unsigned long wb_threshold, unsigned long wb_dirty,
                           unsigned long limit, unsigned long rate, unsigned long dirtied,
                           unsigned long period, long pause, unsigned long start) {
    (void)data;
    (void)wb;
    (void)background;
    (void)limit;
    (void)dirtied;
    (void)period;
    (void)start;
    if (zx_thread_self() != volume_trace.worker)
        return;
    ++volume_trace.balance_seq;
    volume_trace.dirty = dirty;
    volume_trace.threshold = threshold;
    volume_trace.wb_dirty = wb_dirty;
    volume_trace.wb_threshold = wb_threshold;
    volume_trace.rate = rate;
    volume_trace.pause = pause;
    volume_trace.balance_ns = zx_clock_get_monotonic();
    ++volume_trace.balance_seq;
}

static void volume_sync_edge(void *data, void *node, int arg) {
    (void)node;
    if (data == &volume_trace.exited)
        atomic_store_explicit(&volume_trace.result, arg, memory_order_relaxed);
    atomic_fetch_add_explicit((atomic_uint *)data, 1, memory_order_relaxed);
}

static void volume_journal_edge(void *data, void *journal, void *transaction) {
    if (!journal || !transaction)
        return;
    for (unsigned i = 0; i < 4; ++i) {
        struct journal_sample *s = &volume_trace.journals[i];
        uintptr_t key = atomic_load(&s->key);
        if (!key)
            atomic_compare_exchange_strong(&s->key, &key, (uintptr_t)journal);
        if (key && key != (uintptr_t)journal)
            continue;
        uint32_t tid;
        memcpy(&tid, (char *)transaction + sizeof(void *), sizeof tid);
        atomic_store(&s->at, zx_clock_get_monotonic());
        atomic_store(&s->event, ((uint64_t)tid << 8) | (uintptr_t)data);
        break;
    }
}

static void volume_bio_queue(void *data, void *bio) {
    (void)data;
    (void)bio;
    atomic_fetch_add_explicit(&volume_trace.queued, 1, memory_order_relaxed);
}

static void volume_bio_complete(void *data, void *queue, void *bio) {
    (void)data;
    (void)queue;
    (void)bio;
    atomic_fetch_add_explicit(&volume_trace.completed, 1, memory_order_relaxed);
}

static void volume_trace_kernel_diag(void) {
    static _Atomic int64_t last_ns;
    int64_t now = zx_clock_get_monotonic();
    int64_t prev = atomic_load_explicit(&last_ns, memory_order_relaxed);
    if (prev && now - prev < 3000000000LL)
        return;
    atomic_store_explicit(&last_ns, now, memory_order_relaxed);

    uintptr_t word = 0, lr = 0;
    int expected = 0;
    int64_t timeout_ns = 0;
    char wchan[64];
    fl_pal_futex_snapshot(&word, &expected, &timeout_ns, &lr, wchan, sizeof wchan);
    for (char *p = wchan; *p; ++p)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p > 0x7e)
            *p = '_';
    unsigned long long jiffies = 0;
    void *jsym = volume_trace.kernel ? dlsym(volume_trace.kernel, "jiffies_64") : NULL;
    if (jsym)
        jiffies = __atomic_load_n((unsigned long long *)jsym, __ATOMIC_RELAXED);

    char line[320];
    snprintf(line, sizeof line,
             "FL_VOL_FUTEX word=%p exp=%d to_ns=%lld lr=%llx wchan=%s jiffies=%llu\n",
             (void *)word, expected, (long long)timeout_ns, (unsigned long long)lr,
             wchan, jiffies);
    zx_debug_write(line, strnlen(line, sizeof line));

    zx_arm64_thread_state_general_regs_t regs;
    memset(&regs, 0, sizeof regs);
    zx_status_t rc = zx_thread_read_state(volume_trace.worker, ZX_THREAD_STATE_GENERAL_REGS,
                                          &regs, sizeof regs);
    Dl_info dli = {0}, pal_dli = {0};
    uint64_t base = 0, pbase = 0;
    void *kw = volume_trace.kernel ? dlsym(volume_trace.kernel, "kernel_write") : NULL;
    if (kw && dladdr(kw, &dli))
        base = (uint64_t)(uintptr_t)dli.dli_fbase;
    if (dladdr((void *)&fl_cpu_queues_diag, &pal_dli))
        pbase = (uint64_t)(uintptr_t)pal_dli.dli_fbase;

    uint64_t frames[24];
    unsigned nf = 0;
    uint64_t fp = regs.r[29], sp = regs.sp;
    while (rc == ZX_OK && nf < 24 && sp >= 0x10000 && fp > sp &&
           fp - sp < 0x400000ULL && (fp & 15) == 0 &&
           fp >= 0x10000 && fp < 0x800000000000ULL) {
        uint64_t prev_fp = *(const volatile uint64_t *)(uintptr_t)fp;
        uint64_t saved_lr = *(const volatile uint64_t *)(uintptr_t)(fp + 8);
        if (prev_fp <= fp || prev_fp - fp > 65536 ||
            prev_fp - sp >= 0x400000ULL || prev_fp >= 0x800000000000ULL)
            break;
        frames[nf++] = saved_lr;
        fp = prev_fp;
    }
    for (unsigned i = 0;;) {
        int off = !i ?
            snprintf(line, sizeof line, "FL_VOL_BT base=%llx pbase=%llx pc=%llx lr=%llx rc=%d n=%u",
                     (unsigned long long)base, (unsigned long long)pbase,
                     (unsigned long long)regs.pc, (unsigned long long)regs.lr, rc, nf) :
            snprintf(line, sizeof line, "FL_VOL_BT cont=%u", i);
        for (unsigned k = 0; k < 8 && i < nf && off > 0 && (size_t)off < sizeof line; ++k, ++i)
            off += snprintf(line + off, sizeof line - (size_t)off, " f%u=%llx", i,
                            (unsigned long long)frames[i]);
        if (off < 0)
            break;
        size_t len = (size_t)off < sizeof line ? (size_t)off : sizeof line - 1;
        line[len++] = '\n';
        zx_debug_write(line, len);
        if (i >= nf)
            break;
    }

    char cq[1600], cq_line[1700];
    fl_cpu_queues_diag(cq, sizeof cq);
    snprintf(cq_line, sizeof cq_line, "FL_VOL_CQ %s\n", cq);
    zx_debug_write(cq_line, strnlen(cq_line, sizeof cq_line));
}

void fl_volume_trace_stall(unsigned tx) {
    zx_info_thread_t info = {0};
    int rc = zx_object_get_info(volume_trace.worker, ZX_INFO_THREAD, &info, sizeof info, NULL, NULL);
    char line[256];
    snprintf(line, sizeof line,
             "FL_VOL_KERNEL tx=%u info=%d state=%x ext4=%u/%u last_rc=%d bio=%u/%u shrink_ms=%lld\n",
             tx, rc, info.state, atomic_load(&volume_trace.entered), atomic_load(&volume_trace.exited),
             atomic_load(&volume_trace.result), atomic_load(&volume_trace.queued),
             atomic_load(&volume_trace.completed), atomic_load(&volume_trace.shrink_ns) / 1000000);
    zx_debug_write(line, strlen(line));
    unsigned seq = volume_trace.balance_seq;
    snprintf(line, sizeof line,
             "FL_VOL_POOL tx=%u phase=%u free_pages=%ld balance_ms=%lld dirty=%lu/%lu wb=%lu/%lu task_rate=%lu pause=%ld\n",
             tx, atomic_load(&volume_io_phase), buddy_free_pages ?
             __atomic_load_n(buddy_free_pages, __ATOMIC_RELAXED) : -1L,
             atomic_load(&volume_trace.balance_ns) / 1000000, atomic_load(&volume_trace.dirty),
             atomic_load(&volume_trace.threshold), atomic_load(&volume_trace.wb_dirty),
             atomic_load(&volume_trace.wb_threshold), atomic_load(&volume_trace.rate),
             atomic_load(&volume_trace.pause));
    if (!(seq & 1) && seq == volume_trace.balance_seq)
        zx_debug_write(line, strlen(line));
    static const char *const phases[] = {"idle", "start", "lock", "flush", "log", "end"};
    for (unsigned i = 0; i < 4; ++i) {
        struct journal_sample *s = &volume_trace.journals[i];
        uint64_t event = atomic_load(&s->event);
        if (!event)
            continue;
        long long at = atomic_load(&s->at);
        if (event != atomic_load(&s->event))
            continue;
        snprintf(line, sizeof line, "FL_VOL_JBD2 tx=%u slot=%u tid=%u phase=%s at_ms=%lld\n",
                 tx, i, (unsigned)(event >> 8), phases[event & 255], at / 1000000);
        zx_debug_write(line, strlen(line));
    }
    volume_trace_kernel_diag();
}

static int volume_stall_monitor(void *arg) {
    (void)arg;
    for (;;) {
        zx_nanosleep(zx_deadline_after(3000000000LL));
        fl_volume_check_stall();
    }
}

static void volume_trace_start(void *kernel) {
    volume_trace.kernel = kernel;
    volume_trace.worker = zx_thread_self();
    fl_pal_futex_watch(pthread_self());
    int (*bind)(void *, void *, void *) = dlsym(kernel, "tracepoint_probe_register");
    const struct { const char *name; void *fn, *data; } hooks[] = {
        {"__tracepoint_ext4_sync_file_enter", volume_sync_edge, &volume_trace.entered},
        {"__tracepoint_ext4_sync_file_exit", volume_sync_edge, &volume_trace.exited},
        {"__tracepoint_block_bio_queue", volume_bio_queue, NULL},
        {"__tracepoint_block_bio_complete", volume_bio_complete, NULL},
        {"__tracepoint_jbd2_start_commit", volume_journal_edge, (void *)1},
        {"__tracepoint_jbd2_commit_locking", volume_journal_edge, (void *)2},
        {"__tracepoint_jbd2_commit_flushing", volume_journal_edge, (void *)3},
        {"__tracepoint_jbd2_commit_logging", volume_journal_edge, (void *)4},
        {"__tracepoint_jbd2_end_commit", volume_journal_edge, (void *)5},
        {"__tracepoint_balance_dirty_pages", volume_balance, NULL},
    };
    unsigned mask = 0;
    for (unsigned i = 0; bind && i < sizeof hooks / sizeof *hooks; ++i) {
        void *tp = dlsym(kernel, hooks[i].name);
        if (tp && !bind(tp, hooks[i].fn, hooks[i].data))
            mask |= 1u << i;
    }
    thrd_t thread;
    int status = thrd_create(&thread, volume_stall_monitor, NULL);
    if (status == thrd_success)
        thrd_detach(thread);
    char line[96];
    snprintf(line, sizeof line, "FL_VOL_TRACE mask=%x monitor=%d\n", mask, status);
    zx_debug_write(line, strlen(line));
}
