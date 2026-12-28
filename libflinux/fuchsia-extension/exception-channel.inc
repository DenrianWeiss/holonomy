// SPDX-License-Identifier: GPL-2.0-only
// Safety net for faults that Zircon does not deliver through the restricted
// in-thread vectored handler (in_restricted == false or normal-mode faults).
// Never holds gate or allocates in the exception loop, and writes snapshots
// synchronously to UART before replying so they precede any kernel fatal dump.
#include <zircon/syscalls/debug.h>
#include <zircon/syscalls/exception.h>
#include <zircon/errors.h>
#include <dlfcn.h>
#include <elf.h>

extern int fl_guest_exec_pc(uintptr_t pc);
extern zx_status_t __real_zx_debug_write(const char *, size_t);

static uintptr_t exc_span_lo[4], exc_span_hi[4];
static unsigned exc_span_count;

static void exc_note_span(const void *fn) {
    if (!fn || exc_span_count >= 4)
        return;
    Dl_info info;
    memset(&info, 0, sizeof info);
    if (!dladdr(fn, &info) || !info.dli_fbase)
        return;
    uintptr_t base = (uintptr_t)info.dli_fbase;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) || !eh->e_phoff || eh->e_phnum > 128)
        return;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(base + eh->e_phoff);
    uintptr_t lo = base, hi = base;
    for (unsigned i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_vaddr > UINTPTR_MAX - base)
            continue;
        uintptr_t a = base + ph[i].p_vaddr;
        if (ph[i].p_memsz > UINTPTR_MAX - a)
            continue;
        uintptr_t b = a + ph[i].p_memsz;
        if (a < lo)
            lo = a;
        if (b > hi)
            hi = b;
    }
    if (hi <= lo)
        return;
    for (unsigned i = 0; i < exc_span_count; ++i)
        if (exc_span_lo[i] == lo && exc_span_hi[i] == hi)
            return;
    exc_span_lo[exc_span_count] = lo;
    exc_span_hi[exc_span_count] = hi;
    ++exc_span_count;
}

static int exc_in_host_text(uintptr_t pc) {
    for (unsigned i = 0; i < exc_span_count; ++i)
        if (pc >= exc_span_lo[i] && pc < exc_span_hi[i])
            return 1;
    return 0;
}

static void exc_put(const char *buf, int n, size_t cap) {
    if (n <= 0)
        return;
    size_t len = (size_t)n < cap ? (size_t)n : cap - 1;
    __real_zx_debug_write(buf, len);
}

static void exc_deep_diag(void *maps, zx_arm64_thread_state_general_regs_t *regs, zx_koid_t tkoid,
                          uintptr_t far) {
    char b[240];
    int n = snprintf(b, sizeof b, "FL_NEXC_R x0=%llx x1=%llx x8=%llx fp=%llx x19=%llx x26=%llx x27=%llx\n",
                     (unsigned long long)regs->r[0], (unsigned long long)regs->r[1],
                     (unsigned long long)regs->r[8], (unsigned long long)regs->r[29],
                     (unsigned long long)regs->r[19], (unsigned long long)regs->r[26],
                     (unsigned long long)regs->r[27]);
    exc_put(b, n, sizeof b);

    uint64_t scsb = 0;
    size_t rgot = 0;
    zx_status_t rc = zx_process_read_memory(zx_process_self(), regs->tpidr - 0x480, &scsb, 8, &rgot);
    uint64_t scsv[4] = {0};
    size_t rgot2 = 0;
    zx_status_t rc2 = scsb ? zx_process_read_memory(zx_process_self(), scsb, scsv, sizeof scsv, &rgot2) : -1;
    n = snprintf(b, sizeof b, "FL_NEXC_RSCB b=%llx rc=%d v=%llx,%llx,%llx,%llx rc2=%d\n",
                 (unsigned long long)scsb, rc, (unsigned long long)scsv[0],
                 (unsigned long long)scsv[1], (unsigned long long)scsv[2],
                 (unsigned long long)scsv[3], rc2);
    exc_put(b, n, sizeof b);

    if (maps) {
        zx_info_maps_t *m = (zx_info_maps_t *)maps;
        size_t actual = 0, avail = 0;
        zx_status_t mrc = zx_object_get_info(zx_process_self(), ZX_INFO_PROCESS_MAPS, m,
                                             8192 * sizeof *m, &actual, &avail);
        size_t cnt = mrc == ZX_OK && actual <= 8192 ? actual : 0;
        const char *names[4] = {"pc", "far", "sp", "x18"};
        uintptr_t addrs[4] = {regs->pc, far, regs->sp, regs->r[18]};
        for (unsigned k = 0; k < 4; ++k) {
            uintptr_t a = addrs[k];
            int found = 0;
            for (size_t i = 0; i < cnt; ++i) {
                if (m[i].type != ZX_INFO_MAPS_TYPE_MAPPING || a < m[i].base || a - m[i].base >= m[i].size)
                    continue;
                int ln = snprintf(b, sizeof b, "FL_NEXC_MAP r=%s b=%llx s=%llx flg=%x koid=%llu voff=%llx\n",
                                  names[k], (unsigned long long)m[i].base,
                                  (unsigned long long)m[i].size, m[i].u.mapping.mmu_flags,
                                  (unsigned long long)m[i].u.mapping.vmo_koid,
                                  (unsigned long long)m[i].u.mapping.vmo_offset);
                exc_put(b, ln, sizeof b);
                found = 1;
                break;
            }
            if (!found) {
                int ln = snprintf(b, sizeof b, "FL_NEXC_MAP r=%s a=%llx unmapped=1 rc=%d cnt=%zu\n",
                                  names[k], (unsigned long long)a, mrc, cnt);
                exc_put(b, ln, sizeof b);
            }
        }
    }

    for (unsigned i = 0; i < FL_THREAD_SLOTS; ++i) {
        zx_handle_t th_h = atomic_load_explicit(&restricted[i].thread, memory_order_relaxed);
        if (!th_h || th_h == ZX_HANDLE_INVALID)
            continue;
        zx_info_handle_basic_t hb;
        if (zx_object_get_info(th_h, ZX_INFO_HANDLE_BASIC, &hb, sizeof hb, NULL, NULL) || hb.koid != tkoid)
            continue;
        zx_restricted_state_t st;
        memset(&st, 0, sizeof st);
        size_t got = 0;
        zx_status_t srp = zx_process_read_memory(zx_process_self(), (uintptr_t)restricted[i].state,
                                                 &st, sizeof st, &got);
        int ln = snprintf(b, sizeof b,
                          "FL_NEXC_SIDE slot=%u ing=%u spc=%llx ssp=%llx sx0=%llx epoch=%llu rc=%d\n",
                          i, atomic_load(&restricted[i].in_guest), (unsigned long long)st.pc,
                          (unsigned long long)st.sp, (unsigned long long)st.x[0],
                          (unsigned long long)atomic_load(&restricted[i].epoch), srp);
        exc_put(b, ln, sizeof b);
        break;
    }
}

static int exc_listener_main(void *arg) {
    zx_handle_t ch = (zx_handle_t)(uintptr_t)arg;
    void *maps = malloc(8192 * sizeof(zx_info_maps_t));
    for (;;) {
        zx_exception_info_t info;
        zx_handle_t ch_h[4] = {ZX_HANDLE_INVALID, ZX_HANDLE_INVALID, ZX_HANDLE_INVALID,
                               ZX_HANDLE_INVALID};
        uint32_t ab = 0, ah = 0;
        zx_status_t rc = zx_channel_read(ch, 0, &info, ch_h, sizeof info, 4, &ab, &ah);
        if (rc != ZX_OK) {
            zx_nanosleep(zx_clock_get_monotonic() + 10000000LL);
            continue;
        }
        zx_handle_t exc_h = ah >= 1 ? ch_h[0] : ZX_HANDLE_INVALID;
        for (uint32_t i = 1; i < ah && i < 4; ++i)
            if (ch_h[i] != ZX_HANDLE_INVALID)
                zx_handle_close(ch_h[i]);
        if (exc_h == ZX_HANDLE_INVALID || ab < sizeof info)
            continue;

        zx_handle_t th = ZX_HANDLE_INVALID;
        zx_status_t grc = zx_exception_get_thread(exc_h, &th);
        zx_arm64_thread_state_general_regs_t regs;
        memset(&regs, 0, sizeof regs);
        zx_status_t rrc = th != ZX_HANDLE_INVALID ?
            zx_thread_read_state(th, ZX_THREAD_STATE_GENERAL_REGS, &regs, sizeof regs) : ZX_ERR_BAD_HANDLE;
        zx_exception_report_t rep;
        memset(&rep, 0, sizeof rep);
        zx_status_t prc = th != ZX_HANDLE_INVALID ?
            zx_object_get_info(th, ZX_INFO_THREAD_EXCEPTION_REPORT, &rep, sizeof rep, NULL, NULL) :
            ZX_ERR_BAD_HANDLE;

        uint32_t disp = ZX_EXCEPTION_STATE_TRY_NEXT;
        int host_fault = 1;
        uint64_t scs[16];
        memset(scs, 0, sizeof scs);
        size_t scs_read = 0;
        uintptr_t scs_base = regs.r[18] >= 24 ? regs.r[18] - 24 : regs.r[18];
        zx_status_t src = -1;
        if (regs.r[18] >= 24 && !(regs.r[18] & 7))
            src = zx_process_read_memory(zx_process_self(), scs_base, scs, sizeof scs, &scs_read);

        uintptr_t far_addr = prc == ZX_OK ? rep.context.arch.u.arm_64.far : 0;
        if (grc == ZX_OK && rrc == ZX_OK) {
            host_fault = exc_in_host_text(regs.pc) || exc_in_host_text(regs.lr);
            for (unsigned i = 0; !host_fault && i < 16; ++i)
                if (scs[i] && exc_in_host_text((uintptr_t)scs[i]))
                    host_fault = 1;
            uintptr_t app_base = atomic_load_explicit(&trace_app, memory_order_relaxed);
            int guest_code = !host_fault &&
                (fl_guest_exec_pc(regs.pc) ||
                 (app_base && regs.pc - app_base < FL_LOADER_WINDOW));
            if (guest_code)
                disp = ZX_EXCEPTION_STATE_THREAD_EXIT;
            char b[320];
            int n = snprintf(b, sizeof b,
                             "FL_NEXC_%s pid=%d k=%llu.%llu t=%x syn=%d esr=%x far=%llx pc=%llx lr=%llx sp=%llx x18=%llx tp=%llx rc=%d,%d,%d,%d\n",
                             guest_code ? "GUEST" : host_fault ? "HOST" : "PASS",
                             (int)pid, (unsigned long long)info.pid, (unsigned long long)info.tid,
                             (unsigned)(prc == ZX_OK ? rep.header.type : info.type),
                             (int)(prc == ZX_OK ? (int)rep.context.synth_code : 0),
                             (unsigned)(prc == ZX_OK ? rep.context.arch.u.arm_64.esr : 0),
                             (unsigned long long)(prc == ZX_OK ? rep.context.arch.u.arm_64.far : 0),
                             (unsigned long long)regs.pc, (unsigned long long)regs.lr,
                             (unsigned long long)regs.sp, (unsigned long long)regs.r[18],
                             (unsigned long long)regs.tpidr, grc, rrc, prc, src);
            exc_put(b, n, sizeof b);
            exc_deep_diag(maps, &regs, info.tid, far_addr);

            if (host_fault || !guest_code) {
                for (unsigned i = 0; i < 16; i += 4) {
                    int sn = snprintf(b, sizeof b, "FL_NEXC_SCS a=%llx v=%llx,%llx,%llx,%llx\n",
                                      (unsigned long long)(scs_base + i * 8),
                                      (unsigned long long)scs[i], (unsigned long long)scs[i + 1],
                                      (unsigned long long)scs[i + 2], (unsigned long long)scs[i + 3]);
                    exc_put(b, sn, sizeof b);
                }
                uint64_t stk[8];
                memset(stk, 0, sizeof stk);
                size_t stk_read = 0;
                zx_status_t stc = zx_process_read_memory(zx_process_self(), regs.sp, stk,
                                                         sizeof stk, &stk_read);
                for (unsigned i = 0; i < 8; i += 4) {
                    int sn = snprintf(b, sizeof b, "FL_NEXC_STK a=%llx s=%d v=%llx,%llx,%llx,%llx\n",
                                      (unsigned long long)(regs.sp + i * 8), stc,
                                      (unsigned long long)stk[i], (unsigned long long)stk[i + 1],
                                      (unsigned long long)stk[i + 2], (unsigned long long)stk[i + 3]);
                    exc_put(b, sn, sizeof b);
                }
            } else if (prc == ZX_OK && (int)rep.context.synth_code == (int)ZX_ERR_NO_MEMORY) {
                lmk_request_scan();
            }
        } else {
            char b[160];
            int n = snprintf(b, sizeof b, "FL_NEXC_ERR pid=%d k=%llu.%llu rc=%d,%d,%d\n",
                             (int)pid, (unsigned long long)info.pid,
                             (unsigned long long)info.tid, grc, rrc, prc);
            exc_put(b, n, sizeof b);
        }

        zx_status_t src_prop = zx_object_set_property(exc_h, ZX_PROP_EXCEPTION_STATE, &disp,
                                                      sizeof disp);
        if (src_prop != ZX_OK) {
            char b[96];
            int n = snprintf(b, sizeof b, "FL_NEXC_SETPROP_FAIL rc=%d\n", src_prop);
            exc_put(b, n, sizeof b);
        }
        if (th != ZX_HANDLE_INVALID)
            zx_handle_close(th);
        zx_handle_close(exc_h);
    }
    return 0;
}

static void exc_on_thread_start(void) {
    static _Thread_local int done;
    if (done)
        return;
    done = 1;

    static _Atomic int owner_pid = -1;
    for (unsigned tries = 0; tries < 4; ++tries) {
        int cur = atomic_load_explicit(&owner_pid, memory_order_acquire);
        if (cur == (int)pid || cur == -2)
            return;
        if (atomic_compare_exchange_strong_explicit(&owner_pid, &cur, -2, memory_order_acq_rel,
                                                    memory_order_acquire))
            break;
        if (tries == 3)
            return;
    }

    zx_handle_t ch = ZX_HANDLE_INVALID;
    zx_status_t rc = zx_task_create_exception_channel(zx_process_self(), 0, &ch);
    int ok = 0;
    if (rc == ZX_ERR_ALREADY_BOUND) {
        ok = 1;
    } else if (rc == ZX_OK) {
        exc_span_count = 0;
        exc_note_span((const void *)&exc_listener_main);
        exc_note_span((const void *)&thrd_create);
        exc_note_span((const void *)&lmk_monitor);
        thrd_t thread;
        if (thrd_create(&thread, exc_listener_main, (void *)(uintptr_t)ch) == thrd_success) {
            thrd_detach(thread);
            ok = 1;
        } else {
            rc = ZX_ERR_NO_RESOURCES;
            zx_handle_close(ch);
        }
    }
    if (!ok) {
        char b[96];
        int n = snprintf(b, sizeof b, "FL_NEXC_INIT_FAIL pid=%d rc=%d\n", (int)pid, rc);
        exc_put(b, n, sizeof b);
    }
    atomic_store_explicit(&owner_pid, ok ? (int)pid : -1, memory_order_release);
}
