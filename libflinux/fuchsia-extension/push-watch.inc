// SPDX-License-Identifier: GPL-2.0-only
#include "push-init.h"
// At a kernel boundary only. Match the commercial response lifetime by
// both module and caller VMA. No free-form description is ever logged.
static void push_boundary(const zx_restricted_state_t *r, int tid, long nr) {
    static unsigned seen, complete;
    if (complete)
        return;
    uintptr_t sp = r->sp, fp = r->x[29], end = guest_private_stack_limit(sp);
    if (!end)
        end = sp + guest_stack_left(sp);
    for (unsigned i = 0; i < 48 && !(fp & 15); ++i) {
        uintptr_t next, lr, off, lo, hi;
        if (watch_word_at(fp, &next, sp, end) || watch_word_at(fp + 8, &lr, sp, end) ||
            next <= fp || next >= end || (next & 15))
            return;
        lr &= 0xffffffffffffUL;
        unsigned page = lr & 4095;
        uintptr_t current = fp;
        fp = next;
        static const struct { unsigned site; const char *label; } steps[] = {
            {0x219f7c, "work_key"}, {0x1fbb2c, "key_setup"}, {0x1ab378, "exists"},
            {0x1ab5d0, "create"}, {0x1fbb34, "storage"}, {0x1fb384, "load"},
            {0x1fb3f4, "remove"}, {0x1fb42c, "random"}, {0x1fb444, "save"},
            {0x1fb110, "encrypt"}, {0x1ab708, "iv"}, {0x1ab7d8, "session"},
            {0x1aafcc, "init"}, {0x1aade0, "finish"}, {0x1fb140, "write"},
            {0x1fb4a8, "save_failed"}, {0x21a03c, "work_key_failed"},
            {0x21a074, "work_key_failed"}
        };
        static unsigned stages;
        for (unsigned k = 0; k < sizeof steps / sizeof *steps; ++k) {
            if ((steps[k].site & 4095) != page || (stages & (1u << k)))
                continue;
            const char *lib = trace_module(lr, &off, &lo, &hi);
            if (!lib || strcmp(lib, "libpush_manager_service.z.so") || off != steps[k].site)
                continue;
            stages |= 1u << k;
            LOG("FL_PUSH_STEP pid=%d tid=%d phase=%s nr=%ld ms=%ld\n",
                pid, tid, steps[k].label, nr, (long)(zx_clock_get_monotonic() / 1000000));
        }
        // Each of these PushLogger calls has a numeric first argument.
        // Never inspect the other calls, which can have string arguments.
        static const unsigned numeric[] = {0x243fa8, 0x243fd4, 0x243ffc, 0x244024,
                                            0x1ab618, 0x1ab014, 0x1aae28};
        static unsigned reported;
        for (unsigned k = 0; k < sizeof numeric / sizeof *numeric; ++k) {
            if ((numeric[k] & 4095) != page || (reported & (1u << k)) || current - sp < 136)
                continue;
            const char *lib = trace_module(lr, &off, &lo, &hi);
            int rc;
            if (lib && !strcmp(lib, "libpush_manager_service.z.so") && off == numeric[k] &&
                !__arch_copy_from_user(&rc, (const void *)(current - 136), sizeof rc)) {
                reported |= 1u << k;
                LOG("FL_PUSH_STATUS pid=%d tid=%d site=%lx rc=%d\n", pid, tid, off, rc);
            }
        }
        // Filter response return sites before ELF lookup.
        if (page != 0xf78 && page != 0xfb4 && page != 0xfdc && page != 0x004 &&
            page != 0x044 && page != 0xc5c && page != 0xc98 && page != 0x078 &&
            page != 0xbf8 && page != 0xc0c && page != 0xc24 && page != 0xc64 &&
            page != 0xc6c && page != 0xc74 && page != 0xc7c && page != 0xca0)
            continue;
        const char *name = trace_module(lr, &off, &lo, &hi);
        if (!name || strcmp(name, "libpush_manager_service.z.so"))
            continue;
        unsigned step = off == 0x243f78 ? 1 : off == 0x243fb4 ? 2 : off == 0x243fdc ? 3 :
                        off == 0x244004 ? 4 : off == 0x244044 ? 5 : 0;
        if (step && !(seen & (1u << step))) {
            seen |= 1u << step;
            LOG("FL_PUSH_ENTER pid=%d tid=%d step=%u nr=%ld ms=%ld\n",
                pid, tid, step, nr, (long)(zx_clock_get_monotonic() / 1000000));
        }
        if (off == 0x244078 && current - sp >= 152) {
            uintptr_t format;
            int error;
            if (!watch_word_at(current - 8, &format, sp, end) &&
                !__arch_copy_from_user(&error, (const void *)(current - 152), sizeof error)) {
                uintptr_t tag = format - (lr - off);
                const char *stage = tag == 0x5841d ? "infrastructure" : tag == 0x584b0 ? "connection" :
                                    tag == 0x58403 ? "distribute" : tag == 0x583ca ? "open_api" :
                                    tag == 0x5836b ? "sa_listener" : NULL;
                if (stage && error) {
                    complete = 1;
                    LOG("FL_PUSH_FAILURE pid=%d tid=%d stage=%s rc=%d caller=%lx ms=%ld\n",
                        pid, tid, stage, error, off, (long)(zx_clock_get_monotonic()/1000000));
                    return;
                }
            }
        }
        if (off < 0x244bf8 || off > 0x244ca0 || next - sp < 144)
            continue;
        uintptr_t rsp[4];
        if (__arch_copy_from_user(rsp, (const void *)(next - 144), sizeof rsp) ||
            (uint32_t)rsp[0] != 1000900001u)
            continue;
        // libc++ short and long strings. Restrict the copy to this field,
        // excluding the terminator, and require an exact component(errno).
        char field[40];
        int heap = rsp[1] & 1;
        size_t n = heap ? rsp[2] : (rsp[1] & 255) >> 1;
        if (!n || n > sizeof field || (!heap && n > 22))
            continue;
        if (heap) {
            if (__arch_copy_from_user(field, (const void *)rsp[3], n))
                continue;
        } else {
            memcpy(field, (const char *)&rsp[1] + 1, n);
        }
        int error;
        const char *stage = push_init_failure(field, n, &error);
        if (stage) {
            complete = 1;
            LOG("FL_PUSH_FAILURE pid=%d tid=%d stage=%s rc=%d caller=%lx ms=%ld\n",
                pid, tid, stage, error, off, (long)(zx_clock_get_monotonic() / 1000000));
            return;
        }
    }
}
