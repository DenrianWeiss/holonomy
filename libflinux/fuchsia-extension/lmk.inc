// SPDX-License-Identifier: GPL-2.0-only
// Host-pressure LMK driven by guest oom_score_adj. Uses only the shared OOM
// VMO and local guest process exit (terminate_guest) so no cross-process
// signal RPC or guest ELF change is required. One elected scanner per 0.5–1.5s
// across all runners; each runner also polls the shared victim slot.
#include "lmk-policy.h"
#include "memory-abi.h"
#include <limits.h>

extern zx_status_t __real_zx_debug_write(const char *, size_t);

static void lmk_out(const char *s, size_t n) {
    if (n)
        __real_zx_debug_write(s, n);
}

static void lmk_request_scan(void) {
    if (lmk_sh)
        atomic_store_explicit(&lmk_sh->next_scan_ns, 0, memory_order_relaxed);
}

static void lmk_monitor_scan(void) {
    char page[FL_PROC_PAGE];
    int got = hub_proc_read(FL_P_MEMINFO, 0, page);
    if (got <= 0 || (size_t)got > sizeof page)
        return;
    uint64_t free_bytes = guest_mem_bytes(page, (size_t)got, "MemFree");
    if (!free_bytes)
        return;
    int min_adj = lmk_tier_min_adj(free_bytes);
    zx_time_t now = zx_clock_get_monotonic();
    // Reap a pending request when the process exited on its own. A
    // losing scanner must never overwrite another request's generation.
    uint64_t pending = atomic_load_explicit(&lmk_sh->victim, memory_order_acquire);
    unsigned target = (unsigned)pending;
    if (pending && (target >= FL_PID_LIMIT || !tasks->owner[target] ||
                    tasks->proc[target].zombie ||
                    pending != lmk_ticket(target, fl_session_generation(target))))
        atomic_compare_exchange_strong(&lmk_sh->victim, &pending, 0);
    if (free_bytes < (256ULL << 20)) {
        int64_t next = atomic_load(&lmk_sh->next_scan_ns);
        if (next > now + 500000000LL)
            atomic_compare_exchange_strong(&lmk_sh->next_scan_ns, &next, now + 500000000LL);
    }
    int best_pid = 0, best_score = -1;
    unsigned gen = 0;
    unsigned best_uid = 0;
    unsigned pos = 0, hi = 0;
    int top_score = -1, top_pid = 0;
    unsigned top_uid = 0;

    for (int i = 2; i < FL_PID_LIMIT; ++i) {
        uint64_t owner = atomic_load_explicit(&tasks->owner[i], memory_order_relaxed);
        if (!owner || tasks->proc[i].zombie)
            continue;
        unsigned generation = fl_session_generation(i);
        uint32_t raw = atomic_load_explicit(&oom_slots[i].adjustment, memory_order_relaxed);
        int score = raw ? (int)(raw & 0xffffu) - 1000 : 0;
        unsigned uid = atomic_load_explicit(&oom_slots[i].uid, memory_order_relaxed);
        if (score > 0)
            ++pos;
        if (score >= 700)
            ++hi;
        if (score >= 0 && score > top_score) {
            top_score = score;
            top_pid = i;
            top_uid = uid;
        }
        if (!lmk_score_eligible(score, uid, min_adj))
            continue;
        if (!best_pid || lmk_prefer(score, uid, best_score, best_uid)) {
            gen = generation;
            best_pid = i;
            best_score = score;
            best_uid = uid;
        }
    }

    static zx_time_t next_stat_ns;
    if (now >= next_stat_ns && (free_bytes < (1536ULL << 20) || best_pid)) {
        next_stat_ns = now + 15000000000LL;
        char line[224];
        int n = snprintf(line, sizeof line,
                         "FL_LMK_STAT free_mib=%llu min_adj=%d pos=%u hi700=%u top=%d/%d/%u\n",
                         (unsigned long long)(free_bytes >> 20), min_adj, pos, hi, top_pid,
                         top_score, top_uid);
        if (n > 0 && (size_t)n < sizeof line)
            lmk_out(line, (size_t)n);
    }

    if (!best_pid || fl_session_generation(best_pid) != gen || now < atomic_load_explicit(&lmk_sh->next_kill_ns, memory_order_relaxed))
        return;
    zx_time_t next_kill = now + lmk_cooldown_ns(free_bytes);
    zx_time_t seen_kill = atomic_load_explicit(&lmk_sh->next_kill_ns, memory_order_relaxed);
    if (now < seen_kill || !atomic_compare_exchange_strong_explicit(
                               &lmk_sh->next_kill_ns, &seen_kill, next_kill,
                               memory_order_relaxed, memory_order_relaxed))
        return;

    uint64_t expected = 0;
    if (atomic_compare_exchange_strong_explicit(&lmk_sh->victim, &expected, lmk_ticket(best_pid, gen),
                                                memory_order_release, memory_order_relaxed)) {
        atomic_fetch_add_explicit(&lmk_sh->kills, 1, memory_order_relaxed);
        char line[192];
        int n = snprintf(line, sizeof line,
                         "FL_LMK_KILL free_mib=%llu min_adj=%d victim=%d score=%d uid=%u gen=%u\n",
                         (unsigned long long)(free_bytes >> 20), min_adj, best_pid, best_score,
                         best_uid, gen);
        if (n > 0 && (size_t)n < sizeof line)
            lmk_out(line, (size_t)n);
    } else {
        atomic_store_explicit(&lmk_sh->next_kill_ns, now + 500000000LL, memory_order_relaxed);
    }
}

static int lmk_monitor(void *arg) {
    (void)arg;
    for (;;) {
        zx_nanosleep(zx_clock_get_monotonic() + 200000000LL);
        if (!lmk_sh || !oom_slots || !tasks)
            continue;
        uint64_t victim = atomic_load_explicit(&lmk_sh->victim, memory_order_acquire);
        if ((unsigned)victim == (unsigned)pid && pid > 1) {
            if (victim == lmk_ticket(pid, fl_session_generation(pid)) &&
                atomic_compare_exchange_strong_explicit(&lmk_sh->victim, &victim, 0,
                                                        memory_order_acq_rel, memory_order_relaxed)) {
                trace_fatal_signal(9, 0, 0, "lmk", pid);
                terminate_guest(9);
            }
        }
        zx_time_t now = zx_clock_get_monotonic();
        zx_time_t next = atomic_load_explicit(&lmk_sh->next_scan_ns, memory_order_relaxed);
        if (now >= next &&
            atomic_compare_exchange_strong_explicit(&lmk_sh->next_scan_ns, &next,
                                                    now + 1500000000LL, memory_order_relaxed,
                                                    memory_order_relaxed))
            lmk_monitor_scan();
    }
    return 0;
}

static void lmk_ensure_thread(void) {
    static _Atomic int owner_pid = -1;
    for (unsigned tries = 0; tries < 4; ++tries) {
        int cur = atomic_load_explicit(&owner_pid, memory_order_acquire);
        if (cur == (int)pid || cur == -2)
            return;
        if (atomic_compare_exchange_strong_explicit(&owner_pid, &cur, -2, memory_order_acq_rel,
                                                    memory_order_acquire)) {
            thrd_t thread;
            int ok = thrd_create(&thread, lmk_monitor, NULL) == thrd_success;
            if (ok)
                thrd_detach(thread);
            atomic_store_explicit(&owner_pid, ok ? (int)pid : -1, memory_order_release);
            return;
        }
    }
}
