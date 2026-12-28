.section .rodata
.balign 4096
.global fl_volume_start, fl_volume_end
fl_volume_start:
.incbin "out/install-volume.img"
fl_volume_end:

.balign 4096
.global fl_private_start, fl_private_end
fl_private_start:
.incbin "out/private-volume.img"
fl_private_end:

.balign 4096
.global fl_secure_start, fl_secure_end
fl_secure_start:
.incbin "out/secure-volume.img"
fl_secure_end:
