// SPDX-License-Identifier: GPL-2.0-only
// Built with the vendor's kernel headers. Only identity and per-thread
// bookkeeping are initialized. This is not a runnable Linux kernel thread.
#include <linux/sched.h>
#include <liblinux/pal.h>
extern long sched_getaffinity(pid_t, struct cpumask *);

static __thread struct actv_preempt_info activation;
static __thread struct preempt_info process_preempt;
static __thread struct actv_preempt_info *active;

struct actv_preempt_info *zircon_get_preempt(void) { return active; }
void zircon_set_preempt(struct actv_preempt_info *p) { active = p; }
void *liblinux_pal_preempt_init(void) { return &process_preempt; }

int zircon_linux_bind(int tgid, int tid)
{
    struct task_struct *task;
    if (tgid <= 0 || tid <= 0)
        return -EINVAL;
    task = liblinux_actv_task_struct_get();
    if (current && (current != task || task->pid != tid || task->tgid != tgid))
        return -EBUSY;
    task->pid = tid;
    task->tgid = tgid;
    task->thread_info.thread_handle.tid = tid;
    task->cpus_ptr = &task->cpus_mask;
    activation.preempt = liblinux_pal_preempt_init();
    raw_set_preempt(&activation);
    raw_set_current(task);
    return liblinux_pal_tcb_task_struct_set(task);
}

int zircon_linux_pid(void) { return current->tgid; }
int zircon_linux_tid(void) { return current->pid; }
long zircon_linux_affinity(unsigned long *bits)
{
    struct cpumask mask = {0};
    long rc = sched_getaffinity(0, &mask);
    if (!rc)
        *bits = cpumask_bits(&mask)[0];
    return rc;
}

// Keep the vendor cpumask layout on the kernel side of the ABI.
extern long sched_setaffinity(pid_t, const struct cpumask *);
long zircon_linux_task_affinity(int tid, unsigned long *bits, int set)
{
    struct cpumask mask = {0};
    long rc;
    if (set) {
        cpumask_bits(&mask)[0] = *bits;
        return sched_setaffinity(tid, &mask);
    }
    rc = sched_getaffinity(tid, &mask);
    if (!rc)
        *bits = cpumask_bits(&mask)[0];
    return rc;
}
