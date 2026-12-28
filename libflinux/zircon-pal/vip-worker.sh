#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Keep Huawei's validation and guest task metadata. Only the PAL changes.
set -eu
dst=samples/ldk/zircon_vip.c
{
    echo '// SPDX-License-Identifier: GPL-2.0-only'
    echo '#include <linux/sched.h>'
    echo '#include <linux/sched/prio.h>'
    echo '#include <liblinux/pal.h>'
    sed -n '/^int liblinux_set_vip_pri(/,/^}/p' samples/ldk/misc.c
} >"$dst"
grep -q 'liblinux_pal_thread_set_vip_prio(' "$dst"
echo 'obj-y += zircon_vip.o' >>samples/ldk/Makefile
