#!/bin/sh
# Work only inside the disposable Kbuild source tree. Keep the entire
# vendor mm implementation; do not import HongMeng activation identities.
set -eu
src=samples/ldk/misc.c
dst=samples/ldk/zircon_mm.c
awk '
/^#include <lnxbase\/lnxbase.h>/ {skip=1; next}
/^#if LINUX_VERSION_CODE >= KERNEL_VERSION\(6, 6, 0\)/ && skip {
    print "#include <liblinux/internal.h>"
    print "#include <liblinux/pal.h>"
    skip=0
    begin=1
}
/^void liblinux_current_thread_fill\(void\)/ {finish=1; exit}
!skip {print}
END {if (!begin || !finish) exit 1}
' "$src" > "$dst"
for name in __init_current_mm_info __get_mm_by_vskey __liblinux_mm_release liblinux_free_mm; do
    grep -q "$name(" "$dst"
done
if grep -q hm_actv_ "$dst"; then exit 1; fi
echo 'obj-y += zircon_mm.o' >>samples/ldk/Makefile
