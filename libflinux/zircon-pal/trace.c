// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/trace.h>
#include <liblinux/thread.h>
#include <liblinux/fl_port.h>
#include <lib/unwind/unwind_arkts.h>
#include <lib/unwind/unwind_user.h>
#include <stdio.h>
#include <string.h>

static _Thread_local const struct fl_trace *active;
static _Thread_local const struct unwind_user_class_s *ark;
void fl_trace_bind(const struct fl_trace *trace) { active = trace; }

void unwind_user_register_class(unsigned id, const struct unwind_user_class_s *cls) {
    if (id == UNWIND_USER_CLASS_ARKTS)
        ark = cls;
}

static int read_word(const struct unwind_user_context_s *ctx, uintptr_t addr, void *dst,
                     unsigned len) {
    const struct unwind_mem_range_s *stack = ctx->mem_read_arg;
    if (len != sizeof(uintptr_t) || (addr & 7) || addr < stack->start ||
        addr >= stack->end || len > stack->end - addr)
        return -14;
    return liblinux_pal_copy_from_user(dst, (const void *)addr, len) ? -14 : 0;
}

int save_cur_stack_trace_tsk(int tid, char *buff, int size, bool unwind_arkts) {
    if (!buff || size <= 0 || tid <= 0)
        return -22;
    buff[0] = 0;
    if (hm_actv_local_thread_vpid_of() <= 0 || tid != zircon_linux_tid())
        return -3;
    return fl_trace_unwind(active, buff, size, unwind_arkts);
}

// The supervisor must pin the target snapshot and hold its VM lock.
// No TID lookup here: save_cur_stack_trace_tsk retains its current-task ABI.
int fl_trace_unwind(const struct fl_trace *t, char *buff, int size, bool unwind_arkts) {
    if (!buff || size <= 0)
        return -22;
    buff[0] = 0;
    if (!t || !t->limit || !t->module)
        return -95;
    struct unwind_mem_range_s stack = {t->sp, t->limit(t->sp)};
    if (!t->sp || stack.end <= stack.start)
        return -14;
    if (stack.end - stack.start > (8UL << 20))
        stack.end = stack.start + (8UL << 20);
    if (!ark)
        arkts_register_unwind_class();
    struct unwind_user_context_data_s data = {0};
    struct unwind_user_context_s ctx = {ark, &data, read_word, &stack, false};
    struct stack_frame_s frame = {t->fp, t->pc, 0};
    int used = 0;
    for (unsigned i = 0; i < 64 && frame.pc; ++i) {
        uintptr_t offset = 0;
        struct unwind_mem_range_s range = {0};
        const char *name = ctx.in_use ? NULL :
            t->module(frame.pc, &offset, &range.start, &range.end);
        if (!name || strcmp(name, "stub.an"))
            range = (struct unwind_mem_range_s){0};
        _Static_assert(sizeof range == sizeof data.data, "ArkTS context");
        memcpy(data.data, &range, sizeof range);
        int n = name ? snprintf(buff + used, size - used, "#%02u pc %016lx %.96s\n", i, offset, name)
                     : snprintf(buff + used, size - used, "#%02u %s\n", i,
                                ctx.in_use ? "ArkTS bytecode" : "unknown");
        if (n < 0 || n >= size - used) {
            buff[used] = 0;
            return used ? 0 : -28;
        }
        used += n;
        if (frame.fp < stack.start || frame.fp >= stack.end || (frame.fp & 7))
            break;
        struct stack_frame_s next = {0};
        if (unwind_arkts && unwind_user_should_use_current(&ctx, &frame)) {
            next = ark->unwind_next(&ctx, &frame);
        } else if ((frame.fp & 15) || read_word(&ctx, frame.fp, &next.fp, 8) ||
                   read_word(&ctx, frame.fp + 8, &next.pc, 8)) {
            break;
        }
        if (next.fp && next.fp <= frame.fp)
            break;
        frame = next;
    }
    return used ? 0 : -14;
}
