/* SPDX-License-Identifier: GPL-2.0-only */
/* Static PAL builds select yield independently of the kernel scheduler.
 * Full vmlinux retains the vendor's .sched.text grouping. */
#include <linux/sched.h>
#include <liblinux/sched.h>
#undef __sched
#define __sched
