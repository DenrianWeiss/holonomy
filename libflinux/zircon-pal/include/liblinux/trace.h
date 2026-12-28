// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stdbool.h>
struct fl_trace {
    uintptr_t sp, fp, pc;
    uintptr_t (*limit)(uintptr_t sp);
    const char *(*module)(uintptr_t pc, uintptr_t *offset, uintptr_t *start, uintptr_t *end);
};
int fl_trace_unwind(const struct fl_trace *, char *buff, int size, bool unwind_arkts);
void fl_trace_bind(const struct fl_trace *);
int save_cur_stack_trace_tsk(int tid, char *buff, int size, bool unwind_arkts);
