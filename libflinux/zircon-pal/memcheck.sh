#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Retain the vendor forwarding functions, replacing HM signal IPC in the supervisor.
set -eu
dst=samples/ldk/zircon_memcheck.c
{
    echo '// SPDX-License-Identifier: GPL-2.0'
    echo '#include <liblinux/pal.h>'
    sed -n '/^int liblinux_query_process_detail_info(/,$p' samples/ldk/memcheck.c
} >"$dst"
test "$(grep -c 'return liblinux_pal_' "$dst")" = 3
echo 'obj-y += zircon_memcheck.o' >>samples/ldk/Makefile
echo 'samples/ldk/zircon_memcheck.o' >>arch/liblinux/scripts/zircon_objs.txt
