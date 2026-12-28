// C wrapper for the explicit replacement of svc #0 in relinked callers.
.text
.p2align 2
.global fl_call
.type fl_call,%function
fl_call:
    mov x8,x0
    mov x0,x1
    mov x1,x2
    mov x2,x3
    mov x3,x4
    mov x4,x5
    mov x5,x6
    b fl_svc0
.size fl_call,.-fl_call
.global fl_svc0
.type fl_svc0,%function
fl_svc0:
    mov x6,x8
    b fl_dispatch
.size fl_svc0,.-fl_svc0
.section .note.GNU-stack,"",%progbits
