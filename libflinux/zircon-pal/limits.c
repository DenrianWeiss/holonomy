// SPDX-License-Identifier: GPL-2.0-only
// Keep Huawei's sysctl parsing and Linux's admission rules. The runner must
// use one shared owner for these counters across every process in the VM.
#include <linux/futex.h>
#include <linux/hugetlb.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/swap.h>
#include <linux/sysctl.h>
#include <linux/workqueue.h>
#include "limits-vendor.h"

static DEFINE_MUTEX(thread_gate);
static DEFINE_MUTEX(memory_gate);
static int live_threads;
static bool accounting;

int fl_limits_start_threads(unsigned int live);
int fl_limits_thread_get(void);
int fl_limits_thread_put(void);
int fl_limits_start_vm(long committed_pages);
int fl_limits_reserve(struct mm_struct *mm, long pages, int admin);
int fl_limits_release(long pages);

/* Supervisor only, before accepting new requests. A local PID/TID table
 * size is not a Linux-wide limit. Count non-idle tasks, including workers. */
int fl_limits_start_threads(unsigned int live)
{
	int rc = 0;
	if (!totalram_pages() || live > MAX_THREADS)
		return -EINVAL;
	mutex_lock(&thread_gate);
	if (max_threads)
		rc = -EBUSY;
	else {
		set_max_threads(MAX_THREADS);
		live_threads = live;
	}
	mutex_unlock(&thread_gate);
	return rc;
}

int fl_limits_thread_get(void)
{
	int rc = 0;
	mutex_lock(&thread_gate);
	if (!max_threads)
		rc = -ENODEV;
	else if (live_threads >= max_threads)
		rc = -EAGAIN;
	else
		live_threads++;
	mutex_unlock(&thread_gate);
	return rc;
}

int fl_limits_thread_put(void)
{
	int rc = 0;
	mutex_lock(&thread_gate);
	if (!live_threads)
		rc = -EINVAL;
	else
		live_threads--;
	mutex_unlock(&thread_gate);
	return rc;
}

int sysctl_max_threads(struct ctl_table *table, int write,
		       void *buf, size_t *len, loff_t *pos)
{
	int rc;
	mutex_lock(&thread_gate);
	rc = max_threads ? ldk_max_threads(table, write, buf, len, pos) : -EOPNOTSUPP;
	mutex_unlock(&thread_gate);
	return rc;
}

/* Like mmap_init(), after percpu allocation works. Register only when every
 * charge and uncharge uses this ledger. Neither the runner's static mmap
 * path nor LibLinux's rtunimpl.c placeholder guarantees this today. */
int fl_limits_start_vm(long committed_pages)
{
	int rc = -EBUSY;
	if (committed_pages < 0 || !totalram_pages())
		return -EINVAL;
	mutex_lock(&memory_gate);
	if (!accounting) {
		rc = percpu_counter_init(&vm_committed_as, committed_pages, GFP_KERNEL);
		if (!rc) {
			mm_compute_batch(sysctl_overcommit_memory);
			accounting = true;
		}
	}
	mutex_unlock(&memory_gate);
	return rc;
}

int fl_limits_reserve(struct mm_struct *mm, long pages, int admin)
{
	int rc;
	if (pages <= 0 || (admin != 0 && admin != 1))
		return -EINVAL;
	mutex_lock(&memory_gate);
	if (!accounting)
		rc = -ENODEV;
	else if (pages > LONG_MAX - percpu_counter_sum_positive(&vm_committed_as))
		rc = -EOVERFLOW;
	else
		rc = ldk_charge(mm, pages, admin);
	mutex_unlock(&memory_gate);
	return rc;
}

int fl_limits_release(long pages)
{
	int rc = 0;
	mutex_lock(&memory_gate);
	if (!accounting)
		rc = -ENODEV;
	else if (pages <= 0 || pages > percpu_counter_sum_positive(&vm_committed_as))
		rc = -EINVAL;
	else
		vm_unacct_memory(pages);
	mutex_unlock(&memory_gate);
	return rc;
}

int overcommit_policy_handler(struct ctl_table *table, int write,
			      void *buf, size_t *len, loff_t *pos)
{
	int rc;
	mutex_lock(&memory_gate);
	rc = write && !accounting ? -EOPNOTSUPP : ldk_policy(table, write, buf, len, pos);
	mutex_unlock(&memory_gate);
	return rc;
}
