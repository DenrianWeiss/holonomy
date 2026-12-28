.section .rodata
.balign 16
.global runner,runner_end,loader,loader_end
runner:
#ifdef IZ_START_SERVER
.incbin "out/izirconee"
#else
.incbin "out/probe"
#endif
runner_end:
.balign 16
loader:
.incbin "out/ld.so.1"
loader_end:
