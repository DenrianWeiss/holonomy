#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Use definitions from the very same Linux version as the consuming tables.
# Keep fs/drop_caches.o and mm/util.o as providers of the LibLinux paths.
set -eu
dst=samples/ldk/zircon_sysctl.c
{
    cat <<'HEADER'
// SPDX-License-Identifier: GPL-2.0-only
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/pagemap.h>
#include <linux/sched.h>
#include <linux/swap.h>
#include <linux/sysctl.h>
#include <linux/threads.h>
#include <linux/vmstat.h>
extern void drop_pagecache_sb(struct super_block *, void *);
HEADER
    sed -n '/^unsigned int sysctl_nr_open __read_mostly/,/^[[:space:]]*__const_min(INT_MAX/p' fs/file.c
    sed -n '/^#define RESERVED_PIDS/,/^int pid_max_max =/p' kernel/pid.c
    sed -n '/^int panic_timeout =/p; /^unsigned long panic_print;/p' kernel/panic.c
    sed -n '/^int print_fatal_signals __read_mostly;/p' kernel/signal.c
    sed -En '/^const int mmap_rnd_.*bits_(min|max) =/p' mm/mmap.c
    sed -n '/^int vm_swappiness =/p' mm/vmscan.c
    sed -n '/^int sysctl_overcommit_ratio __read_mostly =/,/^}/p
            /^int overcommit_kbytes_handler(/,/^}/p' mm/util.c
    sed -n '/^int sysctl_drop_caches;/p; /^int drop_caches_sysctl_handler(/,/^}/p' fs/drop_caches.c
} >"$dst"
grep -q 'sysctl_nr_open_max =' "$dst"
grep -q 'sysctl_admin_reserve_kbytes' "$dst"
echo 'obj-y += zircon_sysctl.o' >>samples/ldk/Makefile
