// SPDX-License-Identifier: GPL-2.0-only
// OpenHarmony ability_ability_runtime, frameworks/native/appkit/app/
// main_thread.cpp MainThread::Init asks for eager FP/SIMD context switching.
// On this ARM64 backend it is invariant for every activation. fl_enter in
// syscall-stub/restricted.S restores q0..q31, FPCR and FPSR before each
// zx_restricted_enter and saves all of them on return. Contexts are already
// active at the first instruction and remain eager through signals and fork.
enum { FL_ACTV_SET_FPU = 0x53465055, FL_ACTV_EAGER_FPU_BIT = 1 };
static long guest_actv_fpu(const uint64_t *x)
{
    if ((unsigned)x[0] != FL_ACTV_SET_FPU || x[1] != FL_ACTV_EAGER_FPU_BIT ||
        x[2] > 1 || x[3] || x[4])
        return -22;
#if defined(__aarch64__) && defined(__ARM_NEON)
    _Static_assert(sizeof(struct simd) == 32 * 16 + 2 * 8 &&
                   _Alignof(struct simd) >= 16, "restricted.S SIMD frame");
    // Lazy restore would require a guest FP trap on first use. Zircon
    // restricted mode shares these registers with the supervisor.
    if (x[2])
        return 0;
#endif
    return -95;
}
