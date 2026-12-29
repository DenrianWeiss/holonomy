// SPDX-License-Identifier: GPL-2.0-only
#include <stdlib.h>
// A sample describes the last syscall boundary. It is not evidence that a
// particular syscall blocked. Never emit arguments, memory or absolute PCs.
static struct boundary {
    unsigned long count, nr, lr;
    unsigned tid;
} boundaries[FL_THREAD_SLOTS];

// Last SVC boundaries for periodic stall analysis. Separate from the
// synchronized restricted-mode snapshots used for BBox on demand.
struct watch_regs {
    uintptr_t sp, fp, pc, lr, nr, calls;
    unsigned tid;
    int valid;
};
static struct watch_regs watch_regs[FL_THREAD_SLOTS];
static void proc_task_comm(unsigned slot, char comm[16]);
// ZX_INFO_THREAD_STATS cumulative runtime. Keep it separate from stack weight.
static int64_t itimer_runtime(unsigned slot);

static void __attribute__((unused))
watch_note_regs(unsigned slot, unsigned tid, const zx_restricted_state_t *state) {
    if (slot >= FL_THREAD_SLOTS || !state)
        return;
    struct watch_regs *r = &watch_regs[slot];
    r->sp = state->sp;
    r->fp = state->x[29];
    r->pc = state->pc;
    r->lr = state->x[30];
    r->nr = state->x[8];
    r->calls = r->calls + 1;
    r->tid = tid;
    r->valid = 1;
}

static int watch_ci_contains(const char *s, const char *needle) {
    if (!s || !needle || !*needle)
        return 0;
    for (; *s; ++s) {
        const char *a = s, *b = needle;
        while (*a && *b) {
            int ca = (unsigned char)*a, cb = (unsigned char)*b;
            if (ca >= 'A' && ca <= 'Z')
                ca += 'a' - 'A';
            if (cb >= 'A' && cb <= 'Z')
                cb += 'a' - 'A';
            if (ca != cb)
                break;
            ++a;
            ++b;
        }
        if (!*b)
            return 1;
    }
    return 0;
}

static int watch_bms_keyword(const char *s) {
    static const char *const keys[] = {"bms", "bundle", "install", "oncreatenewuser", "task", "ffrt",
                                       "libabilityms", "libability_manager", "libuser_controller"};
    for (unsigned i = 0; i < sizeof keys / sizeof *keys; ++i)
        if (watch_ci_contains(s, keys[i]))
            return 1;
    return 0;
}

static int watch_word_at(uintptr_t addr, uintptr_t *out, uintptr_t start, uintptr_t end) {
    if ((addr & 7) || addr < start || addr >= end || sizeof *out > end - addr)
        return -1;
    return __arch_copy_from_user(out, (const void *)addr, sizeof *out) ? -1 : 0;
}

// Caller holds gate. Formats "module+ELF-VMA-offset" without absolute PCs.
static unsigned watch_unwind(const struct watch_regs *r, unsigned max,
                             char frames_out[][128]) {
    if (r->valid && r->sp) {
        uintptr_t start = r->sp, end = guest_private_stack_limit(start);
        if (!end)
            end = start + guest_stack_left(start);
        if (end > start && end - start <= (8UL << 20)) {
            uintptr_t cur_fp = r->fp, cur_pc = r->pc;
            unsigned n = 0;
            for (unsigned i = 0; i < max && cur_pc; ++i) {
                uintptr_t off = 0, lo = 0, hi = 0;
                const char *mod = trace_module(cur_pc & 0x00ffffffffffffffUL, &off, &lo, &hi);
                snprintf(frames_out[n], 128, "%.64s+%lx", mod ? mod : "unknown", (unsigned long)off);
                ++n;
                // FP/LR are adjacent in AAPCS64. Validate and copy the pair
                // together, once, and skip the unused link after the last frame.
                uintptr_t pair[2];
                if (n == max || (cur_fp & 15) || cur_fp < start || cur_fp >= end ||
                    sizeof pair > end - cur_fp ||
                    __arch_copy_from_user(pair, (const void *)cur_fp, sizeof pair) ||
                    (pair[0] && pair[0] <= cur_fp))
                    break;
                cur_fp = pair[0];
                cur_pc = pair[1];
            }
            if (n)
                return n;
        }
    }
    // Fallback: last syscall caller PC when a register snapshot is unavailable.
    uintptr_t lr = r->valid && r->lr ? r->lr : 0;
    if (!lr)
        return 0;
    uintptr_t off = 0, lo = 0, hi = 0;
    const char *mod = trace_module(lr & 0x00ffffffffffffffUL, &off, &lo, &hi);
    if (!mod)
        mod = "unknown";
    snprintf(frames_out[0], 128, "%.64s+%lx", mod, (unsigned long)off);
    return 1;
}

struct stall_row {
    unsigned slot, pid, tid, nf, eligible, zero_rounds;
    unsigned long long calls, nr, dc, dt_ms;
    uintptr_t pc;
    char comm[16], frames[4][128];
};
static int stall_row_cmp(const void *a, const void *b) {
    const struct stall_row *x = a, *y = b;
    if (x->eligible != y->eligible)
        return x->eligible < y->eligible ? 1 : -1;
    if (x->zero_rounds != y->zero_rounds)
        return x->zero_rounds > y->zero_rounds ? -1 : 1;
    int bx = x->nr == FL_futex || x->nr == FL_ppoll || x->nr == FL_epoll_pwait;
    int by = y->nr == FL_futex || y->nr == FL_ppoll || y->nr == FL_epoll_pwait;
    if (bx != by)
        return bx > by ? -1 : 1;
    if (x->dc != y->dc)
        return x->dc < y->dc ? -1 : 1;
    return x->tid < y->tid ? -1 : x->tid != y->tid;
}

static void watch_sleep_until(zx_time_t end) {
    for (;;) {
        int64_t now = zx_clock_get_monotonic();
        if (now >= end)
            return;
        int64_t next = now + 1000000000LL;
        zx_nanosleep((zx_time_t)(next < end ? next : end));
    }
}

static int sample_stall_deltas(void *unused);
static _Atomic int stall_deltas_spawned;

static void maybe_spawn_stall_deltas(void) {
    const char *sd = guest_domain();
    if (sd && (!strcmp(sd, "u:r:installs:s0") || !strcmp(sd, "u:r:foundation:s0"))) {
        if (!atomic_exchange_explicit(&stall_deltas_spawned, 1, memory_order_relaxed)) {
            thrd_t st;
            if (thrd_create(&st, sample_stall_deltas, NULL) == thrd_success)
                thrd_detach(st);
        }
    }
}

static int sample_stall_deltas(void *unused) {
    (void)unused;
    struct prev_ent {
        unsigned pid, tid, zero_rounds;
        unsigned long long calls;
        int64_t ns;
    };
    struct prev_ent *prev = calloc(FL_THREAD_SLOTS, sizeof *prev);
    struct stall_row *rows = calloc(FL_THREAD_SLOTS, sizeof *rows);
    if (!prev || !rows) {
        free(prev);
        free(rows);
        return 0;
    }
    static const unsigned times[] = {124, 130, 136, 142, 150, 170, 185, 200, 220, 240, 260, 275, 290, 305, 320, 335};
    zx_time_t t0 = zx_clock_get_monotonic();
    for (unsigned round = 0; round < sizeof times / sizeof *times; ++round) {
        watch_sleep_until(t0 + (zx_time_t)times[round] * 1000000000LL);
        // Retry up to ~300ms outside the gate. A skipped round never distorts
        // dt_ms because each slot keeps its own previous timestamp.
        int locked = 0;
        for (unsigned attempt = 0; attempt < 60; ++attempt) {
            if (gate_trylock()) {
                locked = 1;
                break;
            }
            zx_nanosleep(zx_clock_get_monotonic() + 5000000);
        }
        if (!locked)
            continue;
        int64_t now_ns = zx_clock_get_monotonic();
        unsigned count = 0;
        for (unsigned s = 1; s < FL_THREAD_SLOTS; ++s) {
            if (!signals[s].live || !watch_regs[s].valid)
                continue;
            struct watch_regs wr = watch_regs[s];
            struct stall_row *r = &rows[count];
            r->slot = s;
            r->pid = (unsigned)pid;
            r->tid = wr.tid ? wr.tid : (unsigned)(FIRST_TID + s - 2);
            r->pc = wr.pc;
            r->calls = wr.calls;
            r->nr = wr.nr;
            r->eligible = 0;
            r->zero_rounds = 0;
            r->dc = 0;
            r->dt_ms = 0;
            proc_task_comm(s, r->comm);
            r->nf = watch_unwind(&wr, 4, r->frames);
            ++count;
        }
        // Emit LOG lines after dropping gate; prev is observer-local.
        int64_t end_ns = zx_clock_get_monotonic();
        GATE_UNLOCK();
        LOG("FL_WATCH_COST pid=%d type=delta t=%u hold_us=%ld\n",
            pid, times[round], (long)((end_ns - now_ns) / 1000));
        for (unsigned i = 0; i < count; ++i) {
            struct stall_row *r = &rows[i];
            struct prev_ent *p = &prev[r->slot];
            if (p->tid && p->pid == r->pid && p->tid == r->tid &&
                p->ns && now_ns > p->ns) {
                unsigned long long dt_ms = (unsigned long long)(now_ns - p->ns) / 1000000ULL;
                unsigned long long dc = r->calls >= p->calls ? r->calls - p->calls : 0;
                unsigned zr = dc == 0 ? p->zero_rounds + 1 : 0;
                r->dt_ms = dt_ms;
                r->dc = dc;
                r->zero_rounds = zr;
                if (dt_ms >= 500 && dc * 1000ULL < dt_ms * 3ULL &&
                    r->nr != 22 && r->nr != 23 && r->nr != 73 && r->nr != 101)
                    r->eligible = 1;
            }
            p->pid = r->pid;
            p->tid = r->tid;
            p->calls = r->calls;
            p->ns = now_ns;
            p->zero_rounds = r->zero_rounds;
        }
        qsort(rows, count, sizeof *rows, stall_row_cmp);
        zx_time_t emit_start = zx_clock_get_monotonic();
        unsigned emitted = 0;
        for (unsigned i = 0; i < count && emitted < 32; ++i) {
            const struct stall_row *r = &rows[i];
            if (!r->eligible)
                continue;
            pace_observer(emit_start, emitted, 1);
            LOG("FL_STALL_DELTA t=%u pid=%d tid=%u comm=%.16s dc=%llu dt_ms=%llu nr=%llu frames=%u zero_rounds=%u ms=%llu\n",
                times[round], (int)r->pid, r->tid, r->comm, r->dc, r->dt_ms, r->nr, r->nf, r->zero_rounds,
                (unsigned long long)(now_ns / 1000000LL));
            for (unsigned f = 0; f < r->nf && f < 4; ++f)
                LOG("FL_STALL_FRAME pid=%d tid=%u #%u %.110s\n", pid, r->tid, f, r->frames[f]);
            ++emitted;
        }
    }
    free(rows);
    free(prev);
    return 0;
}

static int sample_watch_stacks(void *unused) {
    (void)unused;
    const char *domain = guest_domain();
    const char *exe = exe_path ? exe_path : "";
    int is_foundation = domain && !strcmp(domain, "u:r:foundation:s0");
    int is_huks = domain && !strcmp(domain, "u:r:huks_service:s0");
    int is_acct = (domain && watch_ci_contains(domain, "account")) || watch_ci_contains(exe, "account");
    int is_inst = (domain && !strcmp(domain, "u:r:installs:s0")) ||
                  watch_ci_contains(exe, "installd") || watch_ci_contains(exe, "installs");
    if (!is_foundation && !is_acct && !is_huks && !is_inst)
        return 0;

    static const unsigned acct_times[] = {45, 90, 105, 110, 115, 120, 125, 138, 150, 162, 174, 198, 216, 240, 275, 295, 330};
    static const unsigned bms_times[] = {45, 90, 105, 110, 115, 120, 125, 130, 135, 150, 190, 220, 240, 283, 311, 325};
    maybe_spawn_stall_deltas();
    static const unsigned inst_times[] = {65, 75, 90, 100, 110, 120, 130, 140, 150, 170, 200, 230, 250, 265, 281, 295, 309, 323, 335};
    unsigned max_rounds = (is_acct || is_huks) ? sizeof acct_times / sizeof *acct_times :
                          is_foundation ? sizeof bms_times / sizeof *bms_times :
                                          sizeof inst_times / sizeof *inst_times;

    zx_time_t t0 = zx_clock_get_monotonic();
    for (unsigned round = 0; round < max_rounds; ++round) {
        unsigned target_s;
        const char *tag;
        unsigned cap;
        if (is_acct || is_huks) {
            target_s = acct_times[round];
            tag = is_huks ? "FL_HUKS_WATCH" : "FL_ACCT_WATCH";
            cap = 48;
        } else if (is_foundation) {
            target_s = bms_times[round];
            tag = "FL_BMS_WATCH";
            cap = 64;
        } else {
            target_s = inst_times[round];
            tag = "FL_INST_WATCH";
            cap = 32;
        }
        watch_sleep_until(t0 + (zx_time_t)target_s * 1000000000LL);
        // Copy bounded snapshots under the gate. Do serial I/O after
        // releasing it so every other guest thread can resume syscalls.
        struct watch_row {
            unsigned tid, nf;
            unsigned long long calls, nr;
            long long cpu_ns;
            char comm[16], frames[8][128];
        } *rows = calloc(cap, sizeof *rows);
        if (!rows)
            continue;
        // Retry outside the gate for up to ~300ms so unpacking contention
        // does not drop the installer sample.
        int locked = 0;
        for (unsigned attempt = 0; attempt < 60; ++attempt) {
            if (gate_trylock()) {
                locked = 1;
                break;
            }
            zx_nanosleep(zx_clock_get_monotonic() + 5000000);
        }
        if (!locked) {
            free(rows);
            uint64_t snapshot = atomic_load_explicit(&gate_sample, memory_order_relaxed);
            LOG("%s t=%u pid=%d gate=busy owner_tid=%u last=%u\n",
                tag, target_s, pid,
                atomic_load_explicit(&gate_owner_tid, memory_order_relaxed), (unsigned)snapshot);
            continue;
        }

        int64_t now_ns = zx_clock_get_monotonic();
        unsigned emitted = 0;
        unsigned want_full_rotation = is_foundation && (target_s == 90 || target_s == 240 || target_s == 311);
        unsigned max_pass = want_full_rotation ? 2 : 1;
        for (unsigned pass = 0; pass < max_pass && emitted < cap; ++pass) {
            for (unsigned s = 1; s < FL_THREAD_SLOTS && emitted < cap; ++s) {
                if (!signals[s].live)
                    continue;
                const struct boundary *b = &boundaries[s];
                struct watch_regs wr = watch_regs[s];
                if (!wr.valid) {
                    wr.lr = b->lr;
                    wr.calls = b->count;
                    wr.nr = b->nr;
                }
                unsigned tid = wr.tid ? wr.tid : (b->tid ? b->tid :
                    (s == 1 ? (unsigned)pid : (unsigned)(FIRST_TID + s - 2)));
                char comm[16] = {0};
                proc_task_comm(s, comm);
                char frames_out[8][128] = {{0}};
                unsigned nf = watch_unwind(&wr, 8, frames_out);

                int match = 1;
                if (is_foundation) {
                    // Foundation installer pool threads retain the process
                    // name and may have all eight frames inside Binder.
                    match = target_s > 240 && !strcmp(comm, "sa_main") &&
                            wr.calls > 256 && wr.nr != 101;
                    if (s == 1 || watch_bms_keyword(comm))
                        match = 1;
                    for (unsigned k = 0; !match && k < nf; ++k)
                        if (watch_bms_keyword(frames_out[k]))
                            match = 1;
                    if (!match && b->count) {
                        char one[128] = {0};
                        uintptr_t off = 0, lo = 0, hi = 0;
                        const char *mod = guest_module(b->lr, &off, &lo, &hi);
                        snprintf(one, sizeof one, "%.64s", mod ? mod : "");
                        if (watch_bms_keyword(one))
                            match = 1;
                    }
                    if (pass && match)
                        continue;
                    if (!match) {
                        if (!want_full_rotation || pass == 0)
                            continue;
                        // Broad non-idle rotation on t=90/240: skip nanosleep-only newcomers.
                        unsigned long long calls = wr.valid ? wr.calls : b->count;
                        unsigned long long nr = wr.valid ? wr.nr : b->nr;
                        if (calls < 16 || nr == 101)
                            continue;
                    }
                } else {
                    // Account, HUKS and installd rounds sample all live threads up to cap.
                    if (pass != 0)
                        continue;
                }

                unsigned long long calls = wr.valid ? wr.calls : b->count;
                unsigned long long nr = wr.valid ? wr.nr : b->nr;
                struct watch_row *r = &rows[emitted++];
                r->tid = tid;
                r->nf = nf;
                r->cpu_ns = itimer_runtime(s);
                r->calls = calls;
                r->nr = nr;
                memcpy(r->comm, comm, sizeof comm);
                memcpy(r->frames, frames_out, nf * sizeof frames_out[0]);
            }
        }
        int64_t end_ns = zx_clock_get_monotonic();
        GATE_UNLOCK();
        LOG("FL_WATCH_COST pid=%d type=stack t=%u hold_us=%ld\n",
            pid, target_s, (long)((end_ns - now_ns) / 1000));
        for (unsigned j = 0; j < emitted; ++j) {
            pace_observer(end_ns, j, 1);
            const struct watch_row *r = &rows[j];
            LOG("%s t=%u pid=%d tid=%u comm=%.15s calls=%llu nr=%llu frames=%u cpu_ns=%lld\n",
                tag, target_s, pid, r->tid, r->comm, r->calls, r->nr, r->nf, r->cpu_ns);
            for (unsigned k = 0; k < r->nf; ++k)
                LOG("%s pid=%d tid=%u #0%u %s\n", tag, pid, r->tid, k, r->frames[k]);
        }
        LOG("%s t=%u pid=%d done threads=%u ms=%llu\n", tag, target_s, pid, emitted,
            (unsigned long long)(zx_clock_get_monotonic() / 1000000LL));
        free(rows);
    }
    return 0;
}

static int sample_foundation(void *unused) {
    (void)unused;
    if (!strcmp(exe_path, "/system/bin/sdc")) {
        static const unsigned sdc_times[] = {8, 16, 24, 28};
        zx_time_t t0 = zx_clock_get_monotonic();
        for (unsigned i = 0; i < sizeof sdc_times / sizeof *sdc_times; ++i) {
            zx_nanosleep(t0 + (int64_t)sdc_times[i] * 1000000000L);
            if (!gate_trylock()) {
                LOG("FL_SDC_WATCH t=%u pid=%d gate=busy\n", sdc_times[i], pid);
                continue;
            }
            struct fnd_row { unsigned tid; unsigned long calls, nr, off; const char *mod; } rows[64];
            unsigned nrows = 0;
            for (unsigned j = 0; j < FL_THREAD_SLOTS && nrows < 64; ++j) {
                const struct boundary *b = &boundaries[j];
                if (!b->count || !signals[j].live)
                    continue;
                uintptr_t off = 0, lo, hi;
                const char *mod = guest_module(b->lr, &off, &lo, &hi);
                rows[nrows++] = (struct fnd_row){b->tid, b->count, b->nr, off, mod};
            }
            GATE_UNLOCK();
            for (unsigned k = 0; k < nrows; ++k)
                LOG("FL_SDC_WATCH t=%u tid=%u calls=%lu last=%lu mod=%.40s+%lx\n",
                    sdc_times[i], rows[k].tid, rows[k].calls, rows[k].nr, rows[k].mod ? rows[k].mod : "unknown", rows[k].off);
        }
        return 0;
    }
    static _Atomic int watch_stacks_spawned;
    if (!atomic_exchange_explicit(&watch_stacks_spawned, 1, memory_order_relaxed)) {
        thrd_t wt;
        if (thrd_create(&wt, sample_watch_stacks, NULL) == thrd_success)
            thrd_detach(wt);
    }
    maybe_spawn_stall_deltas();
    (void)watch_note_regs;
    static const unsigned times[] = {10, 20, 45, 90, 125, 135, 150, 240, 360, 480, 570, 660, 750, 840, 930, 1020, 1110};
    zx_time_t start = zx_clock_get_monotonic();
    for (unsigned i = 0; i < sizeof times / sizeof *times; ++i) {
        zx_nanosleep(start + times[i] * 1000000000L);
        if (!gate_trylock()) {
            uint64_t snapshot = atomic_load_explicit(&gate_sample, memory_order_relaxed);
            LOG("FL_FOUNDATION t=%u pid=%d gate=busy owner_tid=%u last=%u\n",
                times[i], pid, atomic_load_explicit(&gate_owner_tid, memory_order_relaxed),
                (unsigned)snapshot);
            continue;
        }
        struct fnd_row { unsigned tid; unsigned long calls, nr, off; const char *mod; } rows[16];
        unsigned nrows = 0;
        // Keep the leader and a rotating sample of up to 16 live workers.
        // Late service startup often uses IDs well past the initial pool.
        unsigned reported = 0;
        for (unsigned j = 0; j <= FL_SECONDARY_THREADS && reported < 16 && nrows < 16; ++j) {
            unsigned slot = j ? 2 + (j - 1 + 16 * i) % FL_SECONDARY_THREADS : 1;
            const struct boundary *b = &boundaries[slot];
            if (!b->count || !signals[slot].live)
                continue;
            reported += slot != 1;
            uintptr_t offset = 0, lo, hi;
            const char *module = guest_module(b->lr, &offset, &lo, &hi);
            rows[nrows++] = (struct fnd_row){b->tid, b->count, b->nr, offset, module};
        }
        GATE_UNLOCK();
        for (unsigned k = 0; k < nrows; ++k)
            LOG("FL_FOUNDATION t=%u pid=%d tid=%u calls=%lu last=%lu caller=%.80s+%lx\n",
                times[i], pid, rows[k].tid, rows[k].calls, rows[k].nr, rows[k].mod ? rows[k].mod : "unknown", rows[k].off);
    }
    return 0;
}

#include "foundation-wait.inc"

struct appspawn_watch_row {
    unsigned tid, nf;
    unsigned long long calls, nr;
    long long cpu_ns;
    char comm[16], frames[14][128];
};

// Dedicated leader sample. The general ring can wrap while a call is blocked.
static _Atomic long spawn_start_ms, spawn_nr, spawn_count, spawn_advice_count, spawn_advice_ms;
static void sample_spawn_runtime(void);
static int sample_appspawn_stacks(void *mode) {
    int ui = (uintptr_t)mode == 2;
    int data = (uintptr_t)mode == 3;
    int web = (uintptr_t)mode == 4;
    const char *tag = web ? "RENDERER" : data ? "DDMS" : ui ? "UI" : "APP_SPAWN";
    int focused = data;
    unsigned next_s = 90;
    // Full per-worker unwinds contend with rendering on the guest gate
    // and serial console. Keep the leader and any delayed owner by default.
#ifdef FL_VERBOSE_APP_STACKS
    const int verbose = 1;
#else
    const int verbose = 0;
#endif
    unsigned capacity = web ? 16 : ui ? 48 : (data || verbose) ? 24 : 2;
    static const unsigned times[] = {10, 15, 20, 30, 45, 60, 90, 120, 180, 240, 300};
    zx_time_t t0 = zx_clock_get_monotonic();
    for (unsigned round = 0; focused ? next_s <= 360 : round < (ui ? 26 : sizeof times / sizeof *times); ++round) {
        unsigned target_s = focused ? next_s : ui ? 240 + 60 * round : times[round];
        if (focused)
            // DDMS workers otherwise account for thousands of gate-held
            // unwinds during package install. Retain the dense diagnostic mode.
            next_s += data && !verbose ? 10 : 2;
        watch_sleep_until(t0 + (zx_time_t)target_s * 1000000000LL);
        struct appspawn_watch_row *rows =
            (struct appspawn_watch_row *)calloc(capacity, sizeof *rows);
        if (!rows)
            continue;
        if (!web && !ui && !focused) {
            sample_spawn_runtime();
            long start = atomic_load(&spawn_start_ms);
            long now = zx_clock_get_monotonic() / 1000000;
            LOG("FL_SPAWN_MAIN pid=%d ms=%ld calls=%ld nr=%ld active_ms=%ld madvise=%ld total_ms=%ld\n",
                pid, now, atomic_load(&spawn_count), atomic_load(&spawn_nr), start ? now-start : 0L,
                atomic_load(&spawn_advice_count), atomic_load(&spawn_advice_ms));
        }
        unsigned retry = 0, delayed_owner = 0;
        while (!gate_trylock() && ++retry < 60)
            zx_nanosleep(zx_clock_get_monotonic() + 5000000);
        if (retry == 60) {
            long held = atomic_load(&gate_owner_ns);
            LOG("FL_%s_WATCH t=%u pid=%d gate=busy owner=%u hold_ms=%ld last=%u\n",
                tag, target_s, pid, atomic_load(&gate_owner_tid),
                held ? (long)((zx_clock_get_monotonic()-held)/1000000) : 0L, (unsigned)atomic_load(&gate_sample));
            // The memory-pressure path can suspend allocation for seconds.
            // Retry outside the gate and sample just the leader and owner
            // after the stall. Do not move future observer deadlines.
            unsigned owner = atomic_load(&gate_owner_tid);
            if (!owner) {
                free(rows);
                continue;
            }
            retry = 0;
            while (!gate_trylock() && ++retry < 40)
                zx_nanosleep(zx_clock_get_monotonic() + 50000000);
            if (retry == 40) {
                free(rows);
                continue;
            }
            delayed_owner = owner;
        }
        // The observer is a native thread with its own mount namespace
        // pointer. Read the guest leader's task name under the gate instead.
        // The kernel task name keeps the last 15 bytes of the bundle name.
        if (verbose && !focused && !ui && signals[1].live) {
            char comm[16] = {0};
            proc_task_comm(1, comm);
            if (!strcmp(comm, "ohos.sceneboard") || !strcmp(comm, "os.settingsdata") ||
                !strcmp(comm, "i.hmos.settings") || !strcmp(comm, "m.ohos.settings")) {
                focused = 1;
                next_s = target_s + 2;
            }
        }
        char leader[16] = {0};
        if (!web && !ui && signals[1].live)
            proc_task_comm(1, leader);
        int browser = !strcmp(leader, "ei.hmos.browser");
        unsigned emitted = 0;
        for (unsigned s = 1; s < FL_THREAD_SLOTS && emitted < capacity; ++s) {
            if (!signals[s].live)
                continue;
            const struct boundary *b = &boundaries[s];
            struct watch_regs wr = watch_regs[s];
            if (!wr.valid) {
                wr.lr = b->lr;
                wr.calls = b->count;
                wr.nr = b->nr;
            }
            unsigned tid = wr.tid ? wr.tid : (b->tid ? b->tid :
                (s == 1 ? (unsigned)pid : (unsigned)(FIRST_TID + s - 2)));
            if ((delayed_owner || (!web && !ui && !data && !verbose && !browser)) && s != 1 && tid != delayed_owner)
                continue;
            struct appspawn_watch_row *r = &rows[emitted];
            r->tid = tid;
            r->calls = wr.valid ? wr.calls : b->count;
            r->nr = wr.valid ? wr.nr : b->nr;
            proc_task_comm(s, r->comm);
            r->cpu_ns = itimer_runtime(s);
            r->nf = watch_unwind(&wr, s == 1 ? 14 : 6, r->frames);
            emitted++;
            // Avoid creating a second long gate stall when the first
            // sampled stack or module is already cold.
            if (zx_clock_get_monotonic() - atomic_load(&gate_owner_ns) >= 3000000)
                break;
        }
        if (browser)
            capacity = 96; // next round, allocate outside the gate
        GATE_UNLOCK();
        uint64_t ms = (uint64_t)(zx_clock_get_monotonic() / 1000000LL);
        for (unsigned j = 0; j < emitted; ++j) {
            const struct appspawn_watch_row *r = &rows[j];
            LOG("FL_%s_WATCH t=%u pid=%d tid=%u comm=%.15s calls=%llu nr=%llu frames=%u ms=%llu cpu_ns=%lld\n",
                tag, target_s, pid, r->tid, r->comm, r->calls, r->nr, r->nf,
                (unsigned long long)ms, r->cpu_ns);
            for (unsigned k = 0; k < r->nf; ++k)
                LOG("FL_%s_FRAME pid=%d tid=%u #%u ms=%llu %s\n",
                    tag, pid, r->tid, k, (unsigned long long)ms, r->frames[k]);
        }
        LOG("FL_%s_WATCH t=%u pid=%d done threads=%u ms=%llu\n",
            tag, target_s, pid, emitted, (unsigned long long)ms);
        free(rows);
    }
    return 0;
}

#if defined(FL_UI_FLAME) && FL_UI_FLAME
static int64_t itimer_runtime(unsigned slot);
// Charge thread CPU between observed SVCs to the ending stack. This is a
// boundary profile, not a PC interrupt sample or time spent in the SVC.
static void ui_profile_boundary(unsigned slot) {
    static unsigned emitted;
    static _Thread_local unsigned tick;
    static _Thread_local int64_t last;
    if (++tick % 8 || emitted >= 6000)
        return;
    long ms = zx_clock_get_monotonic() / 1000000;
    if (ms < 185000 || ms >= 650000)
        return;
    char comm[16] = {0};
    proc_task_comm(1, comm);
    const char *role = !strcmp(comm, "ohos.sceneboard") ? "SceneBoard" :
        !strcmp(guest_domain(), "u:r:render_service:s0") ? "RS" : NULL;
    if (!role)
        return;
    int64_t now = itimer_runtime(slot);
    if (now <= 0)
        return;
    int64_t delta = now - last;
    if (last && delta >= 0 && delta < 8000000)
        return;
    int first = !last;
    last = now;
    if (first || delta <= 0)
        return;
    char frames[8][128], stack[1024] = {0};
    unsigned n = watch_unwind(&watch_regs[slot], 8, frames);
    if (!n)
        return;
    for (unsigned j = 0; j < n; ++j) {
        if (j)
            strcat(stack, ";");
        strcat(stack, frames[j]);
    }
    ++emitted;
    LOG("FL_UI_CPU ms=%ld role=%s tid=%u us=%ld nr=%lu frames=%s\n",
        ms, role, watch_regs[slot].tid, (long)(delta / 1000),
        (unsigned long)watch_regs[slot].nr, stack);
}
#endif

// Called under the guest gate. The initial AppSpawn domain admits an
// observer once per process. Changing to the application domain must not
// freeze the last pre-sandbox registers or exclude newly created workers.
static void appspawn_syscall_boundary(const zx_restricted_state_t *state, int tid,
                                      int initial_spawn, unsigned long call) {
    static int observing;
    if (!observing) {
        if (!initial_spawn)
            return;
        thrd_t wt;
        if (thrd_create(&wt, sample_appspawn_stacks, (void *)(uintptr_t)initial_spawn) != thrd_success)
            return;
        thrd_detach(wt);
        observing = 1;
    }
    unsigned slot = fl_thread_slot((unsigned)tid, pid);
    if (slot && slot < FL_THREAD_SLOTS) {
        watch_note_regs(slot, (unsigned)tid, state);
        // Include fast-path calls that did not acquire the gate. This is
        // the sequence of the saved boundary, not the number of samples.
        watch_regs[slot].calls = call;
#if defined(FL_UI_FLAME) && FL_UI_FLAME
        ui_profile_boundary(slot);
#endif
        boundaries[slot] = (struct boundary){call, state->x[8], state->x[30], (unsigned)tid};
    }
}
