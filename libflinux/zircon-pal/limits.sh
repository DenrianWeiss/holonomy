#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run only inside a disposable Huawei Kbuild tree.
set -eu
d=samples/ldk
cp /port/limits.c "$d/zircon_limits.c"
{
    sed -n '/^#define MIN_THREADS /p; /^#define MAX_THREADS /p; /^static int max_threads;/p
            /^static void set_max_threads(/,/^}/p
            /^int sysctl_max_threads(/,/^}/p' kernel/fork.c |
        sed 's/^int sysctl_max_threads(/static int ldk_max_threads(/'
    sed -n '/^struct percpu_counter vm_committed_as /p' mm/util.c
    sed -n '/^static void sync_overcommit_as(/,/^}/p
            /^int overcommit_policy_handler(/,/^}/p
            /^unsigned long vm_commit_limit(/,/^}/p
            /^int __vm_enough_memory(/,/^}/p' mm/util.c |
        sed 's/^int overcommit_policy_handler(/static int ldk_policy(/
             s/^int __vm_enough_memory(/static int ldk_charge(/
             s/schedule_on_each_cpu(sync_overcommit_as);/if ((ret = schedule_on_each_cpu(sync_overcommit_as))) { mm_compute_batch(sysctl_overcommit_memory); return ret; }/
             s/percpu_counter_read_positive(/percpu_counter_sum_positive(/'
} >"$d/limits-vendor.h"
grep -q '^static int ldk_charge(' "$d/limits-vendor.h"
grep -q 'schedule_on_each_cpu(sync_overcommit_as)' "$d/limits-vendor.h"
echo 'obj-y += zircon_limits.o' >>"$d/Makefile"
