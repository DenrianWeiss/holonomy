// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>

// Distinct from the guest state saved by restricted.S. This stack belongs
// to the hosting thread while it executes liblinux kernel NEON sections.
struct simd_state {
    _Alignas(16) uint64_t q[32][2];
    uint64_t fpcr, fpsr;
};
_Static_assert(sizeof(struct simd_state) == 528, "ARM64 NEON frame size");
static _Thread_local struct simd_state states[4];
static _Thread_local unsigned depth;

__attribute__((visibility("hidden")))
void fl_fpu_push(const struct simd_state *state) {
    if (depth >= sizeof states / sizeof *states)
        __builtin_trap();
    states[depth++] = *state;
}
__attribute__((visibility("hidden")))
void fl_fpu_pop(struct simd_state *state) {
    if (!depth)
        __builtin_trap();
    *state = states[--depth];
}
