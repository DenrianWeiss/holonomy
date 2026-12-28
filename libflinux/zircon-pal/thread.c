// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/thread.h>
#include <liblinux/stall-diag.h>
#include <stdio.h>
#include <string.h>
#include <stdatomic.h>
#include <threads.h>
#include <pthread.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

void liblinux_pal_thread_yield(void) {
    thrd_yield();
    fl_cpu_resume();
}

int liblinux_pal_thread_setname(const liblinux_pal_thread_handle_t *thread, const char *name) {
    if (!thread || !name)
        return -22;
    size_t n = 0;
    while (n < 15 && name[n])
        n++;
    if (thread->handle != zx_thread_self()) {
        return fl_kthread_setname(thread, name, n);
    }
    return zx_object_set_property(zx_thread_self(), ZX_PROP_NAME, name, n) ? -5 : 0;
}

int liblinux_pal_thread_getname(char *name) {
    char full[ZX_MAX_NAME_LEN] = {0};
    if (!name)
        return -22;
    if (zx_object_get_property(zx_thread_self(), ZX_PROP_NAME, full, sizeof full))
        return -5;
    memcpy(name, full, 15);
    name[15] = 0;
    return 0;
}

int liblinux_pal_cpu_config_ex(unsigned long *mask, unsigned long bytes, int preempt) {
    (void)preempt;
    unsigned n = zx_system_get_num_cpus();
    if (!mask || !n || bytes < sizeof *mask || n > 64)
        return -22;
    *mask = n == 64 ? ~0UL : (1UL << n) - 1;
    return n;
}
int liblinux_pal_cpu_config(unsigned long *mask, unsigned long *map, unsigned long count,
                            int preempt) {
    unsigned long online;
    int n = liblinux_pal_cpu_config_ex(&online, sizeof online, preempt);
    if (n < 0 || !mask)
        return -22;
    if (map && count < (unsigned)n)
        return -28;
    // Guest logical affinity IDs only. Hardware MPIDRs and the GIC are
    // owned by Zircon. Do not use these IDs for device programming.
    if (map)
        for (int i = 0; i < n; ++i)
            map[i] = i;
    *mask = online;
    return n;
}

int liblinux_pal_cpu_topology(unsigned int *topo, unsigned int size) {
    unsigned n = zx_system_get_num_cpus();
    if (!topo || !n || n > 64)
        return -22;
    if (size < n * 3 * sizeof *topo)
        return -28;
    // Huawei arch/liblinux/kernel/cpu.c wants thread, core, package.
    for (unsigned i = 0; i < n; ++i) {
        topo[3*i] = 0;
        topo[3*i + 1] = i;
        topo[3*i + 2] = 0;
    }
    return 0;
}

int liblinux_pal_get_task_sched_time(struct liblinux_tcb_time *time) {
    if (!time)
        return -22;
    zx_info_task_runtime_t info;
    if (zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME, &info,
                           sizeof info, NULL, NULL) || info.cpu_time < 0 || info.queue_time < 0)
        return -5;
    // Both counters are cumulative nanoseconds for the calling thread.
    // Total runnable time excludes sleeping and blocked intervals.
    time->runtime = info.cpu_time;
    time->ready = info.queue_time;
    time->total = time->runtime + time->ready;
    return 0;
}

unsigned liblinux_pal_processor_id(void) {
    zx_info_thread_stats_t info;
    if (zx_object_get_info(zx_thread_self(), ZX_INFO_THREAD_STATS, &info, sizeof info, NULL, NULL))
        return UINT32_MAX;
    return info.last_scheduled_cpu;
}

// The restricted state has its own guest TPIDR_EL0. These slots belong
// exclusively to the Fuchsia thread executing the syscall dispatcher.
static _Thread_local const void *activation_task;
static _Thread_local void *thread_task;

int liblinux_pal_thread_set_my_data(const void *p) {
    activation_task = p;
    return 0;
}
void *liblinux_pal_thread_get_my_data(void) { return (void *)activation_task; }
int liblinux_pal_tcb_task_struct_set(void *p) {
    if (thread_task && p && thread_task != p)
        return -16;
    thread_task = p;
    return 0;
}
unsigned long long liblinux_pal_tcb_task_struct_get(void) {
    return (uintptr_t)thread_task;
}
// Huawei uses 2 at sched_cpu_dying and 0 before the CPU-up IPI.
// Restrict the Linux process eligibility mask. This does not offline a
// physical CPU or give us a Zircon profile resource for thread migration.
static _Atomic unsigned long excluded;
static _Atomic unsigned long boot_mask = ~0UL;

// Called after Linux bringup_nonboot_cpus. maxcpus=0 keeps the boot CPU.
// CPU feature patching and page protections remain Zircon responsibilities.
void smp_cpus_done(unsigned int max_cpus) {
    unsigned n = zx_system_get_num_cpus();
    if (n > max_cpus)
        n = max_cpus;
    if (!n)
        n = 1;
    atomic_store(&boot_mask, n >= 64 ? ~0UL : (1UL << n) - 1);
}
void liblinux_pal_process_set_slv(unsigned cpu, unsigned level) {
    if (cpu >= 64 || cpu >= zx_system_get_num_cpus())
        return;
    if (level == 2)
        atomic_fetch_or(&excluded, 1UL << cpu);
    else if (level == 0) {
        atomic_fetch_or(&boot_mask, 1UL << cpu);
        atomic_fetch_and(&excluded, ~(1UL << cpu));
    }
}

int fl_worker_mask(unsigned long *mask, unsigned level) {
    int n = liblinux_pal_cpu_config_ex(mask, sizeof *mask, 0);
    if (n < 0)
        return n;
    *mask &= atomic_load(&boot_mask);
    // CPU stopper and hotplug workers must finish the transition on the
    // outgoing logical CPU after normal workers have been excluded.
    if (level != 2)
        *mask &= ~atomic_load(&excluded);
    return *mask ? 0 : -11;
}

int fl_online_mask(unsigned long *mask) {
    return fl_worker_mask(mask, 0);
}

// The Kbuild caller owns preempt state and rechecks it after rescheduling.
// This scheduling point does not pin the Zircon thread to its current CPU.
void liblinux_pal_preempt_resched(void) { liblinux_pal_thread_yield(); }

// The guest TID namespace is separate from Zircon KOIDs. Resolve the bound
// activation only. An unrelated thread must not inherit the caller's name.
int liblinux_pal_get_thread_name(int tid, char *comm, int len) {
    if (!comm || len < 1)
        return -22;
    comm[0] = 0;
    if (!thread_task || tid != zircon_linux_tid())
        return -3;
    char name[16];
    int rc = liblinux_pal_thread_getname(name);
    if (rc)
        return rc;
    size_t n = strlen(name);
    if (n >= (size_t)len)
        n = len - 1;
    memcpy(comm, name, n);
    comm[n] = 0;
    return 0;
}

// No process in the generic guest has a kernel pointer disclosure grant.
int liblinux_pal_kptr_restrict(void) { return 2; }

// Huawei routes sigaltstack to SVR_SYSMGR. Follow Linux 6.6 do_sigaltstack
// with the guest's SP, never the supervisor thread's C stack.
#include <liblinux/fl_port.h>
#define FL_SS_AUTODISARM (1u << 31)
#define FL_SS_DISABLE 2u
#define FL_SS_ONSTACK 1u
static _Thread_local struct fl_altstack alternate;

void fl_altstack_save(struct fl_altstack *out) { *out = alternate; }
void fl_altstack_restore(const struct fl_altstack *saved) {
    alternate = saved ? *saved : (struct fl_altstack){0};
}

long zircon_linux_sigaltstack(const struct fl_altstack *set, struct fl_altstack *get,
                              unsigned long sp) {
    struct fl_altstack old = alternate, next;
    int active = !(old.flags & FL_SS_AUTODISARM) && sp > old.sp && sp - old.sp <= old.size;
    old.flags = (old.flags & FL_SS_AUTODISARM) |
                (!old.size ? FL_SS_DISABLE : active ? FL_SS_ONSTACK : 0);
    if (set) {
        if (__arch_copy_from_user(&next, set, sizeof next))
            return -14;
        if (active)
            return -1;
        unsigned mode = next.flags & ~FL_SS_AUTODISARM;
        if (mode == FL_SS_DISABLE)
            next.sp = next.size = 0;
        else if (mode != 0 && mode != FL_SS_ONSTACK)
            return -22;
        else if (next.size < 5120) // ARM64 MINSIGSTKSZ
            return -12;
        next.padding = 0;
        alternate = next;
    }
    return get && __arch_copy_to_user(get, &old, sizeof old) ? -14 : 0;
}

static _Atomic(fl_memcheck_service) memcheck_service;
void fl_bind_memcheck_service(fl_memcheck_service service) {
    atomic_store(&memcheck_service, service);
}

// samples/ldk/memcheck.c carries si_addr as an opaque command word. Only
// the supervisor calls this function with a kernel-owned siginfo object.
int liblinux_send_memcheck_signal(int target, int sig, struct kernel_siginfo *info) {
    if (target <= 0 || !info || (sig != 40 && sig != 44 && sig != 45))
        return -22;
    struct fl_memcheck_info data;
    memcpy(&data, info, sizeof data);
    if (data.signo != sig || data.code != -6) // SI_TKILL
        return -22;
    data.error = data.padding = 0;
    fl_memcheck_service service = atomic_load(&memcheck_service);
    if (!service)
        return -19;
    int rc = service(target, &data);
    // platform/linux/memcheck.h expects MEMCHECK_PID_INVALID for vanished PIDs.
    return rc == -3 ? (int)0xffdeadffu : rc;
}

static _Atomic(fl_signal_service) signal_service;

void fl_bind_signal_service(fl_signal_service service) {
    atomic_store(&signal_service, service);
}

int fl_route_signal(enum fl_signal_op op, int target, int sig) {
    if ((unsigned)op > FL_SIGNAL_IGNORED || (unsigned)sig > 64 || target <= 0 ||
        (op == FL_SIGNAL_IGNORED && !sig))
        return -22;
    fl_signal_service service = atomic_load(&signal_service);
    return service ? service(op, target, sig) : -19;
}

void liblinux_pal_process_signal(int group, int sig) {
    if (sig > 0)
        (void)fl_route_signal(FL_SIGNAL_GROUP, group, sig);
}

void liblinux_pal_process_signal_with_pid(int pid, int sig) {
    if (pid < 0 && pid != (-2147483647 - 1))
        (void)fl_route_signal(FL_SIGNAL_GROUP, -pid, sig);
    else
        (void)fl_route_signal(FL_SIGNAL_PID, pid, sig);
}

int liblinux_pal_signal_isignored(int pid, int sig) {
    return fl_route_signal(FL_SIGNAL_IGNORED, pid, sig) > 0;
}

// Device work may migrate between physical cores. The Linux per-CPU
// selection must stay stable throughout a callback on its virtual CPU.
static _Thread_local unsigned int virtual_cpu = UINT32_MAX;
static _Thread_local int cpu_worker_bound;
void fl_cpu_resume(void) {
    unsigned long mask;
    if (cpu_worker_bound || liblinux_pal_sched_getaffinity(0, &mask))
        return;
    unsigned cpu = virtual_cpu == UINT32_MAX ? liblinux_pal_processor_id() : virtual_cpu;
    virtual_cpu = cpu < 64 && (mask & (1UL << cpu)) ? cpu : (unsigned)__builtin_ctzl(mask);
}

unsigned int fl_virtual_cpu(unsigned int limit) {
    if (virtual_cpu == UINT32_MAX)
        fl_cpu_resume();
    return virtual_cpu < limit ? virtual_cpu : 0;
}

// Per-vCPU workers serialize Huawei's 11 virtual IPI types and ordinary
// CPU work. Queues and callback addresses stay in the supervisor process.
#define FL_NR_IPI 11
struct fl_cpu_work {
    int irq;
    void (*fn)(void *);
    void *data;
};
struct fl_cpu_queue {
    mtx_t lock;
    cnd_t ready;
    int started;
    zx_futex_t sequence;
    void (*timer_init)(void), (*timer_event)(void);
    int timer_ready;
    _Atomic zx_time_t deadline;
    unsigned head;
    _Atomic unsigned count;
    _Atomic unsigned event_calls, rearm_calls;
    _Atomic int last_exp_ns;
    unsigned busy[FL_NR_IPI];
    _Atomic zx_handle_t worker_thread;
    int (*handler[FL_NR_IPI])(int, void *);
    struct fl_cpu_work work[64];
};
static struct fl_cpu_queue queues[64];
static once_flag queues_once = ONCE_FLAG_INIT;
static unsigned initialized;

static void create_queues(void) {
    for (; initialized < 64; initialized++) {
        struct fl_cpu_queue *q = &queues[initialized];
        if (mtx_init(&q->lock, mtx_plain) != thrd_success)
            return;
        if (cnd_init(&q->ready) != thrd_success) {
            mtx_destroy(&q->lock);
            return;
        }
    }
}

static struct fl_cpu_queue *queue_for(unsigned cpu) {
    call_once(&queues_once, create_queues);
    return cpu < initialized && cpu < zx_system_get_num_cpus() ? &queues[cpu] : NULL;
}

// libdh-lnxbase also links a private, reduced architecture archive. Its
// thread-local current/preempt slots cannot initialize a separately loaded
// kernel. Freeze the choice before the first IPI worker starts.
static pthread_mutex_t context_lock = PTHREAD_MUTEX_INITIALIZER;
static int (*core_context)(void);
static int context_started;

int fl_cpu_context_bind(int (*setup)(void)) {
    if (!setup)
        return -22;
    pthread_mutex_lock(&context_lock);
    int rc = context_started || core_context ? -16 : 0;
    if (!rc)
        core_context = setup;
    pthread_mutex_unlock(&context_lock);
    return rc;
}

// Sequence and deadline are protected by q->lock. A rearm between unlocking
// and entering the kernel makes zx_futex_wait return immediately.
static void wake_cpu(struct fl_cpu_queue *q) {
    atomic_fetch_add(&q->sequence, 1);
    zx_futex_wake(&q->sequence, 1);
}

static int cpu_worker(void *arg) {
    struct fl_cpu_queue *q = arg;
    zx_handle_t self_handle = 0;
    if (!zx_handle_duplicate(zx_thread_self(), ZX_RIGHT_SAME_RIGHTS, &self_handle)) {
        mtx_lock(&q->lock);
        if (!q->worker_thread) {
            q->worker_thread = self_handle;
            self_handle = 0;
        }
        mtx_unlock(&q->lock);
        if (self_handle)
            zx_handle_close(self_handle);
    }
    cpu_worker_bound = 1;
    virtual_cpu = (unsigned)(q - queues);
    // Reserve worker IDs above the guest PID and thread ranges.
    pthread_mutex_lock(&context_lock);
    context_started = 1;
    int (*setup)(void) = core_context;
    pthread_mutex_unlock(&context_lock);
    int rc = setup ? setup() : zircon_linux_bind(0x10000 + virtual_cpu, 0x10000 + virtual_cpu);
    mtx_lock(&q->lock);
    q->started = rc ? -1 : 2;
    cnd_broadcast(&q->ready);
    if (rc) {
        mtx_unlock(&q->lock);
        return rc;
    }
    int served_timer = 0;
    for (;;) {
        if (q->timer_init && !q->timer_ready) {
            void (*init)(void) = q->timer_init;
            mtx_unlock(&q->lock);
            init();
            mtx_lock(&q->lock);
            q->timer_ready = 1;
            cnd_broadcast(&q->ready);
            continue;
        }
        zx_time_t deadline = q->timer_event ? q->deadline : ZX_TIME_INFINITE;
        // Even a zero-delay rearm must let pending IPIs make progress.
        if ((!served_timer || !q->count) && deadline != ZX_TIME_INFINITE &&
            zx_clock_get_monotonic() >= deadline) {
            served_timer = 1;
            atomic_fetch_add_explicit(&q->event_calls, 1, memory_order_relaxed);
            void (*event)(void) = q->timer_event;
            q->deadline = ZX_TIME_INFINITE;
            mtx_unlock(&q->lock);
            event();
            mtx_lock(&q->lock);
            if (q->timer_event && q->deadline == ZX_TIME_INFINITE)
                q->deadline = zx_deadline_after(10000000LL);
            continue;
        }
        if (!q->count) {
            int seq = atomic_load(&q->sequence);
            mtx_unlock(&q->lock);
            zx_futex_wait(&q->sequence, seq, ZX_HANDLE_INVALID, deadline);
            mtx_lock(&q->lock);
            continue;
        }
        served_timer = 0;
        struct fl_cpu_work work = q->work[q->head];
        q->head = (q->head + 1) % 64;
        q->count--;
        int (*handler)(int, void *) = work.irq < 0 ? NULL : q->handler[work.irq];
        mtx_unlock(&q->lock);
        if (handler)
            handler(work.irq, NULL);
        else
            work.fn(work.data);
        mtx_lock(&q->lock);
        if (handler)
            q->busy[work.irq]--;
    }
}

void fl_cpu_queues_diag(char *buf, unsigned cap) {
    if (!buf || !cap)
        return;
    buf[0] = 0;
    zx_time_t now = zx_clock_get_monotonic();
    size_t used = 0;
    for (unsigned i = 0; i < 64 && used + 1 < cap; ++i) {
        struct fl_cpu_queue *q = &queues[i];
        if (q->started <= 0)
            continue;
        zx_info_thread_t tinfo;
        unsigned state = ~0u;
        zx_handle_t thread = atomic_load_explicit(&q->worker_thread, memory_order_relaxed);
        if (thread && !zx_object_get_info(thread, ZX_INFO_THREAD, &tinfo, sizeof tinfo, NULL, NULL))
            state = tinfo.state;
        zx_time_t dl = atomic_load_explicit(&q->deadline, memory_order_relaxed);
        long long dl_ms = dl == ZX_TIME_INFINITE ? -999999999LL :
            (long long)((dl - now) / 1000000);
        unsigned cnt = atomic_load_explicit(&q->count, memory_order_relaxed);
        unsigned ev = atomic_load_explicit(&q->event_calls, memory_order_relaxed);
        unsigned ra = atomic_load_explicit(&q->rearm_calls, memory_order_relaxed);
        int nx = atomic_load_explicit(&q->last_exp_ns, memory_order_relaxed);
        int n = snprintf(buf + used, cap - used, "%s%u:st%x/%d ev%u ra%u nx%d dl%lld c%u",
                         used ? " " : "", i, state, __atomic_load_n(&q->timer_ready, __ATOMIC_RELAXED),
                         ev, ra, nx, dl_ms, cnt);
        if (n < 0 || (size_t)n >= cap - used) {
            buf[cap - 1] = 0;
            break;
        }
        used += (size_t)n;
    }
}

int liblinux_register_ipi_handler(int irq, int (*handler)(int, void *), unsigned cpu) {
    struct fl_cpu_queue *q = queue_for(cpu);
    if (!q || (unsigned)irq >= FL_NR_IPI || !handler)
        return -22;
    mtx_lock(&q->lock);
    int rc = q->handler[irq] && q->handler[irq] != handler ? -16 : 0;
    if (!rc)
        q->handler[irq] = handler;
    mtx_unlock(&q->lock);
    return rc;
}

int liblinux_unregister_ipi(int irq, unsigned cpu) {
    struct fl_cpu_queue *q = queue_for(cpu);
    if (!q || (unsigned)irq >= FL_NR_IPI)
        return -22;
    mtx_lock(&q->lock);
    int rc = q->busy[irq] ? -16 : q->handler[irq] ? 0 : -2;
    if (!rc)
        q->handler[irq] = NULL;
    mtx_unlock(&q->lock);
    return rc;
}

static int start_cpu_locked(struct fl_cpu_queue *q) {
    int rc = 0;
    if (!q->started) {
        thrd_t worker;
        if (thrd_create(&worker, cpu_worker, q) == thrd_success) {
            q->started = 1;
            thrd_detach(worker);
        } else {
            rc = -11;
        }
    }
    while (q->started == 1)
        cnd_wait(&q->ready, &q->lock);
    return q->started < 0 ? -11 : rc;
}

// Huawei modules/devhost/kevtd.c registers a one-shot clock event device
// from each CPU's own kernel context. The module must stay loaded for the VM lifetime.
static atomic_int timers_bound;
int lnxbase_vtimer_init(void (*event)(void), void (*init)(void), uint32_t mask) {
    if (!event || !init || !mask)
        return -22;
    for (unsigned cpu = 0; cpu < 32; cpu++)
        if ((mask & (1u << cpu)) && !queue_for(cpu))
            return -22;
    if (atomic_exchange(&timers_bound, 1))
        return -16;
    // Start every requested CPU before publishing any callback.
    for (unsigned cpu = 0; cpu < 32; cpu++) {
        if (!(mask & (1u << cpu)))
            continue;
        struct fl_cpu_queue *q = &queues[cpu];
        mtx_lock(&q->lock);
        int rc = start_cpu_locked(q);
        mtx_unlock(&q->lock);
        if (rc) {
            atomic_store(&timers_bound, 0);
            return rc;
        }
    }
    for (unsigned cpu = 0; cpu < 32; cpu++) {
        if (!(mask & (1u << cpu)))
            continue;
        struct fl_cpu_queue *q = &queues[cpu];
        mtx_lock(&q->lock);
        q->deadline = ZX_TIME_INFINITE;
        q->timer_event = event;
        q->timer_init = init;
        if (cpu_worker_bound && cpu == virtual_cpu) {
            mtx_unlock(&q->lock);
            init();
            mtx_lock(&q->lock);
            q->timer_ready = 1;
        } else {
            wake_cpu(q);
            while (!q->timer_ready)
                cnd_wait(&q->ready, &q->lock);
        }
        mtx_unlock(&q->lock);
    }
    return 0;
}

int lnxbase_vtimer_set_next_event(int expires_ns) {
    // -1 stops the clock event, -2 detaches it for CPU shutdown.
    if (expires_ns < -2)
        return -22;
    struct fl_cpu_queue *q = queue_for(fl_virtual_cpu(64));
    if (!q)
        return -22;
    mtx_lock(&q->lock);
    int rc = q->timer_event ? 0 : -19;
    if (!rc) {
        atomic_fetch_add_explicit(&q->rearm_calls, 1, memory_order_relaxed);
        atomic_store_explicit(&q->last_exp_ns, expires_ns, memory_order_relaxed);
        q->deadline = expires_ns < 0 ? ZX_TIME_INFINITE : zx_deadline_after(expires_ns);
        wake_cpu(q);
    }
    mtx_unlock(&q->lock);
    return rc;
}

static int enqueue_cpu(unsigned cpu, struct fl_cpu_work work) {
    struct fl_cpu_queue *q = queue_for(cpu);
    if (!q)
        return -22;
    mtx_lock(&q->lock);
    int rc = start_cpu_locked(q);
    if (q->started < 0 || q->count == 64)
        rc = -11;
    if (work.irq >= 0 && !q->handler[work.irq])
        rc = -2;
    if (!rc) {
        if (work.irq >= 0)
            q->busy[work.irq]++;
        q->work[(q->head + q->count++) % 64] = work;
        wake_cpu(q);
    }
    mtx_unlock(&q->lock);
    return rc;
}

// Hardware IRQ numbers are independent of the 11 explicit IPI vectors.
// A hint affects future device work only. Never redirect a targeted IPI.
#define FL_IRQ_COUNT 65536UL
static _Atomic unsigned long irq_hints[FL_IRQ_COUNT];
int liblinux_pal_irq_set_affinity_hint(unsigned long irq, unsigned long mask) {
    if (irq >= FL_IRQ_COUNT)
        return -22;
    atomic_store(&irq_hints[irq], mask);
    return 0;
}

int fl_dispatch_irq(unsigned long irq, void (*fn)(void *), void *data) {
    if (irq >= FL_IRQ_COUNT || !fn)
        return -22;
    unsigned long online;
    int rc = fl_online_mask(&online);
    if (rc)
        return rc;
    unsigned long preferred = atomic_load(&irq_hints[irq]) & online;
    unsigned cpu = __builtin_ctzl(preferred ? preferred : online);
    return enqueue_cpu(cpu, (struct fl_cpu_work){-1, fn, data});
}

int liblinux_pal_smp_call_cpu(int irq, unsigned cpu) {
    if ((unsigned)irq >= FL_NR_IPI)
        return -22;
    return enqueue_cpu(cpu, (struct fl_cpu_work){irq, NULL, NULL});
}
int fl_queue_cpu_work(unsigned cpu, void (*fn)(void *), void *data) {
    return fn ? enqueue_cpu(cpu, (struct fl_cpu_work){-1, fn, data}) : -22;
}
void lnxbase_invoke_on_cpu(unsigned cpu, void (*fn)(void *), void *data) {
    if (fl_queue_cpu_work(cpu, fn, data))
        zx_debug_write("FL_CPU_WORK failed\n", 19);
}

// Private process ID in the Linux supervisor namespace. Kernel worker TIDs
// start at 0x20000. Do not infer a process identity from a guest thread ID.
static _Atomic int supervisor;
int fl_supervisor_bind(int pid) {
    if (pid <= 0 || pid >= 0x20000)
        return -22;
    int empty = 0;
    return atomic_compare_exchange_strong(&supervisor, &empty, pid) ? 0 : -16;
}
int liblinux_process_pid(void) {
    return atomic_load(&supervisor);
}
// Vendor netlink checkpoint ABI. Only a bound user activation has a
// virtual process id. Never substitute a Zircon KOID or supervisor pid.
int hm_actv_local_thread_vpid_of(void) {
    if (!thread_task || thread_task != activation_task || liblinux_pal_is_thread_ctx())
        return -3;
    int pid = zircon_linux_pid();
    return pid > 0 ? pid : -3;
}
unsigned long long liblinux_pal_current_mm(void) {
    // Restricted-mode execution shares its Zircon process's address space.
    // The KOID names the space and confers no right to access another one.
    zx_info_handle_basic_t info;
    if (zx_object_get_info(zx_process_self(), ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return 0;
    return info.koid;
}
void current_thread_name_fill(char *comm, unsigned size) {
    if (!comm || !size)
        return;
    char name[16] = {0};
    liblinux_pal_thread_getname(name);
    size_t len = strlen(name);
    if (len >= size)
        len = size - 1;
    memcpy(comm, name, len);
    comm[len] = 0;
}
int liblinux_pal_query_main_thread(int tid, int *main_tid, char *comm, unsigned size) {
    if (!main_tid || !comm || !size)
        return -22;
    if (!thread_task || thread_task != activation_task || liblinux_pal_is_thread_ctx() ||
        tid <= 0 || (tid != zircon_linux_tid() && tid != zircon_linux_pid()))
        return -3;
    int pid = zircon_linux_pid();
    char full[ZX_MAX_NAME_LEN] = {0};
    if (pid <= 0)
        return -3;
    if (pid == zircon_linux_tid()) {
        if (liblinux_pal_thread_getname(full))
            return -5;
    } else if (zx_object_get_property(zx_process_self(), ZX_PROP_NAME, full, sizeof full)) {
        return -5;
    }
    full[sizeof full - 1] = 0;
    size_t len = strlen(full);
    if (len >= size)
        len = size - 1;
    memcpy(comm, full, len);
    comm[len] = 0;
    *main_tid = pid;
    return 0;
}

// Only a scoped system-info resource is retained. Query the per-CPU
// counters directly rather than treating the ARM timer rate as CPU kHz.
#include <zircon/syscalls/resource.h>
#include <pthread.h>
#include <stdlib.h>
static pthread_mutex_t power_lock = PTHREAD_MUTEX_INITIALIZER;
static zx_handle_t stats_resource;
static fl_cpu_query frequency;
static bool (*freq_allowed)(void);
static unsigned resumes;

int fl_cpu_stats_bind(unsigned handle) {
    zx_handle_t copy = ZX_HANDLE_INVALID;
    if (handle) {
        zx_info_resource_t r;
        if (zx_object_get_info(handle, ZX_INFO_RESOURCE, &r, sizeof r, NULL, NULL) ||
            r.kind != ZX_RSRC_KIND_SYSTEM || r.base != ZX_RSRC_SYSTEM_INFO_BASE ||
            r.size != 1 || zx_handle_duplicate(handle, ZX_RIGHT_SAME_RIGHTS, &copy))
            return -22;
    }
    pthread_mutex_lock(&power_lock);
    if (stats_resource)
        zx_handle_close(stats_resource);
    stats_resource = copy;
    pthread_mutex_unlock(&power_lock);
    return 0;
}

unsigned long long liblinux_pal_get_cpu_idle_time(unsigned cpu, unsigned long long *wall, int io_busy) {
    // Zircon's idle_time already measures idle CPU residency. There is
    // no separate per-CPU Linux iowait category to add to this counter.
    (void)io_busy;
    unsigned count = zx_system_get_num_cpus();
    if (cpu >= count)
        return 0;
    zx_info_cpu_stats_t *stats = calloc(count, sizeof *stats);
    if (!stats)
        return 0;
    unsigned long long idle = 0;
    size_t actual = 0;
    pthread_mutex_lock(&power_lock);
    if (stats_resource && !zx_object_get_info(stats_resource, ZX_INFO_CPU_STATS, stats,
                                             count * sizeof *stats, &actual, NULL)) {
        for (size_t i = 0; i < actual; i++) {
            if (stats[i].cpu_number == cpu && stats[i].idle_time >= 0) {
                idle = stats[i].idle_time / 1000;
                if (wall)
                    *wall = zx_clock_get_monotonic() / 1000;
                break;
            }
        }
    }
    pthread_mutex_unlock(&power_lock);
    free(stats);
    return idle;
}

void fl_cpu_policy_bind(fl_cpu_query query, bool (*allowed)(void)) {
    pthread_mutex_lock(&power_lock);
    frequency = query;
    freq_allowed = allowed;
    pthread_mutex_unlock(&power_lock);
}
static struct fl_cpu_khz cpu_khz(unsigned cpu) {
    pthread_mutex_lock(&power_lock);
    fl_cpu_query query = frequency;
    pthread_mutex_unlock(&power_lock);
    struct fl_cpu_khz sample = {0};
    if (!query || cpu >= zx_system_get_num_cpus() || query(cpu, &sample))
        return (struct fl_cpu_khz){0};
    return sample;
}
unsigned liblinux_pal_cpufreq_quick_get(unsigned cpu) { return cpu_khz(cpu).current; }
unsigned liblinux_pal_cpufreq_quick_get_max(unsigned cpu) { return cpu_khz(cpu).maximum; }
unsigned liblinux_pal_cpufreq_quick_get_hw_max(unsigned cpu) { return cpu_khz(cpu).hardware_maximum; }
bool liblinux_pal_get_freq_privileged_user(void) {
    pthread_mutex_lock(&power_lock);
    bool (*allowed)(void) = freq_allowed;
    pthread_mutex_unlock(&power_lock);
    return allowed && allowed();
}

// Only a board power service can attest a completed suspend/resume.
// Worker freeze requests are not a successful hardware suspend.
void fl_platform_resume(void) {
    pthread_mutex_lock(&power_lock);
    resumes = (resumes + 1) & INT32_MAX;
    pthread_mutex_unlock(&power_lock);
}
int liblinux_pal_suspend_cnt_read(int *count) {
    if (!count)
        return -22;
    pthread_mutex_lock(&power_lock);
    *count = (int)resumes;
    pthread_mutex_unlock(&power_lock);
    return 0;
}

// GCC's ARM64 outlined acquire CAS returns the observed word on either
// branch. PAL is built with -mno-outline-atomics, so this lowers to LL/SC
// without depending on the guest's optional LSE extensions or libgcc.
unsigned __aarch64_cas4_acq(unsigned expected, unsigned desired, unsigned *ptr) {
    __atomic_compare_exchange_n(ptr, &expected, desired, 0, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE);
    return expected;
}
