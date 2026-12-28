// SPDX-License-Identifier: GPL-2.0-only
// The kernel scans this pointer during setup_arch. Keep the blob alive.
.section .data.fl_qemu_fdt,"aw",%progbits
.balign 8
.global fl_qemu_fdt
.hidden fl_qemu_fdt
fl_qemu_fdt:
#ifdef FL_EXT4_PROBE
.incbin "out/probe-guest.dtb"
#elif defined(FL_GUEST_BYTES)
.incbin "out/volume-guest.dtb"
#else
.incbin "out/qemu-guest.dtb"
#endif
.global fl_qemu_fdt_end
.hidden fl_qemu_fdt_end
fl_qemu_fdt_end:
