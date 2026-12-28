.section .rodata
.balign 16
.global runner,runner_end,loader,loader_end
#ifndef FL_CHILD
runner:
#ifdef FL_IZ_LAUNCH
.incbin "out/runner-iz"
#elif defined(FL_CORE_LAUNCH)
.incbin "out/runner-core"
#elif defined(FL_VIRTGPU)
.incbin "out/runner-tee"
#else
.incbin "out/runner"
#endif
runner_end:
#endif
.balign 16
loader:
.incbin "out/runtime/lib/ld.so.1"
loader_end:

#ifdef FL_IZ_LAUNCH
.balign 16
.global iz_runner,iz_runner_end
iz_runner:
.incbin "../izirconee/out/iz-volume"
iz_runner_end:
#endif
