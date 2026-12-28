#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
scripts/config --enable STACKPROTECTOR --enable STACKPROTECTOR_STRONG
header=arch/liblinux/include/asm/stackprotector.h
grep -q '1103515245' "$header"
sed -i '/^extern unsigned long __stack_chk_guard;/a\extern int liblinux_pal_get_random_u64(u64 *value);
    /get canary the way as the hmlibc/d
    /1103515245/c\	u64 value;\
	do {\
		if (liblinux_pal_get_random_u64(\&value))\
			__builtin_trap();\
		value \&= ~0xffULL;\
	} while (!value);\
	__stack_chk_guard = value;
' "$header"

# Alpine GCC appends -fno-stack-protector to cc1_options for -nostdlib
# even when Kbuild explicitly requests strong instrumentation. Preserve
# freestanding linkage and reapply only an explicit strong request.
if grep -qx CONFIG_CC_IS_GCC=y .config &&
   gcc -dumpspecs | grep -q 'nostdlib.*ffreestanding:-fno-stack-protector'; then
    cat >zircon-guard.specs <<'SPEC'
%rename cc1_options ldk_cc1_options
*cc1_options:
%(ldk_cc1_options) %{fstack-protector-strong:-fstack-protector-strong}
SPEC
    echo 'KBUILD_CFLAGS += -specs=$(srctree)/zircon-guard.specs' >>Makefile
fi
