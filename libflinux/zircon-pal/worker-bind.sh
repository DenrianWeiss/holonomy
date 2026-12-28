#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Apply only to the disposable Huawei 6.6 CONFIG_LIBLINUX build. Cached
# workers may be parked, so kthread_bind_mask's inactive wait is unsafe.
set -eu
src=kernel/workqueue.c
test "$(grep -c '^[[:space:]]set_cpus_allowed_ptr(worker->task, pool_allowed_cpus(pool));$' "$src")" = 1
sed -i '/^[[:space:]]set_cpus_allowed_ptr(worker->task, pool_allowed_cpus(pool));$/c\
	{\
		struct task_struct *p = worker->task;\
		const struct cpumask *mask = pool_allowed_cpus(pool);\
		unsigned long irqflags;\
\
		/* Match __kthread_bind_mask before publishing the worker. */\
		raw_spin_lock_irqsave(\&p->pi_lock, irqflags);\
		do_set_cpus_allowed(p, mask);\
		/* The pool owns affinity even for a CPU being prepared. \
		 * rebind_workers applies the mask once that CPU is online. */\
		p->flags |= PF_NO_SETAFFINITY;\
		raw_spin_unlock_irqrestore(\&p->pi_lock, irqflags);\
	}' "$src"
grep -Fq 'raw_spin_lock_irqsave(&p->pi_lock, irqflags);' "$src"
grep -Fq 'p->flags |= PF_NO_SETAFFINITY;' "$src"
