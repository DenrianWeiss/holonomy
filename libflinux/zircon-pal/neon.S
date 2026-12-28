// SPDX-License-Identifier: GPL-2.0-only
// The DSO's TLS resolver and memcpy can use SIMD themselves. Capture the
// complete state on the stack before crossing a C call boundary.
.text
.p2align 2
.global liblinux_pal_fpu_save
.type liblinux_pal_fpu_save,%function
liblinux_pal_fpu_save:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    sub sp, sp, #528
    stp q0, q1, [sp, #0]
    stp q2, q3, [sp, #32]
    stp q4, q5, [sp, #64]
    stp q6, q7, [sp, #96]
    stp q8, q9, [sp, #128]
    stp q10, q11, [sp, #160]
    stp q12, q13, [sp, #192]
    stp q14, q15, [sp, #224]
    stp q16, q17, [sp, #256]
    stp q18, q19, [sp, #288]
    stp q20, q21, [sp, #320]
    stp q22, q23, [sp, #352]
    stp q24, q25, [sp, #384]
    stp q26, q27, [sp, #416]
    stp q28, q29, [sp, #448]
    stp q30, q31, [sp, #480]
    mrs x9, fpcr
    mrs x10, fpsr
    str x9, [sp, #512]
    str x10, [sp, #520]
    mov x0, sp
    bl fl_fpu_push
    msr fpcr, xzr
    msr fpsr, xzr
    add sp, sp, #528
    ldp x29, x30, [sp], #16
    ret
.size liblinux_pal_fpu_save, .-liblinux_pal_fpu_save

.global liblinux_pal_fpu_restore
.type liblinux_pal_fpu_restore,%function
liblinux_pal_fpu_restore:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    sub sp, sp, #528
    mov x0, sp
    bl fl_fpu_pop
    ldr x9, [sp, #512]
    ldr x10, [sp, #520]
    msr fpcr, x9
    msr fpsr, x10
    ldp q0, q1, [sp, #0]
    ldp q2, q3, [sp, #32]
    ldp q4, q5, [sp, #64]
    ldp q6, q7, [sp, #96]
    ldp q8, q9, [sp, #128]
    ldp q10, q11, [sp, #160]
    ldp q12, q13, [sp, #192]
    ldp q14, q15, [sp, #224]
    ldp q16, q17, [sp, #256]
    ldp q18, q19, [sp, #288]
    ldp q20, q21, [sp, #320]
    ldp q22, q23, [sp, #352]
    ldp q24, q25, [sp, #384]
    ldp q26, q27, [sp, #416]
    ldp q28, q29, [sp, #448]
    ldp q30, q31, [sp, #480]
    add sp, sp, #528
    ldp x29, x30, [sp], #16
    ret
.size liblinux_pal_fpu_restore, .-liblinux_pal_fpu_restore
.section .note.GNU-stack,"",%progbits
