// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
typedef struct {
    unsigned long long tcb_cref;
    int tid;
    unsigned long long handle;
} liblinux_pal_thread_handle_t;
_Static_assert(sizeof(liblinux_pal_thread_handle_t) == 24, "ARM64 thread ABI");
void liblinux_pal_thread_yield(void);
void fl_cpu_resume(void);
int liblinux_pal_thread_setname(const liblinux_pal_thread_handle_t *, const char *);
int liblinux_pal_thread_getname(char *);
int liblinux_pal_cpu_config_ex(unsigned long *, unsigned long, int);
int liblinux_pal_cpu_config(unsigned long *, unsigned long *, unsigned long, int);
int liblinux_pal_cpu_topology(unsigned int *, unsigned int);
void smp_cpus_done(unsigned int);
void yield(void);
unsigned liblinux_pal_processor_id(void);
struct liblinux_tcb_time {
    unsigned long long total, runtime, ready;
};
int liblinux_pal_get_task_sched_time(struct liblinux_tcb_time *);
int liblinux_pal_thread_set_my_data(const void *);
void *liblinux_pal_thread_get_my_data(void);
int liblinux_pal_tcb_task_struct_set(void *);
unsigned long long liblinux_pal_tcb_task_struct_get(void);
int liblinux_pal_sched_getaffinity(int, unsigned long *);
int zircon_linux_bind(int, int);
int zircon_linux_pid(void);
int zircon_linux_tid(void);
long zircon_linux_affinity(unsigned long *);
long zircon_linux_task_affinity(int, unsigned long *, int);
void fl_guest_affinity_seed(unsigned, unsigned long);
unsigned long fl_guest_affinity_current(void);
void liblinux_pal_preempt_resched(void);
void liblinux_pal_process_set_slv(unsigned, unsigned);
int liblinux_pal_get_thread_name(int, char *, int);
int liblinux_pal_kptr_restrict(void);

// ARM64 Linux stack_t layout. Keep padding explicit for guest copies.
struct fl_altstack {
    unsigned long sp;
    unsigned flags, padding;
    unsigned long size;
};
_Static_assert(sizeof(struct fl_altstack) == 24, "ARM64 stack_t");
long zircon_linux_sigaltstack(const struct fl_altstack *, struct fl_altstack *, unsigned long);
void fl_altstack_save(struct fl_altstack *);
void fl_altstack_restore(const struct fl_altstack *);

// Process numbers are scoped to the guest. A positive group ID stays
// distinct from kill(-1), which denotes a broadcast in the Linux ABI.
enum fl_signal_op { FL_SIGNAL_PID, FL_SIGNAL_GROUP, FL_SIGNAL_IGNORED };
typedef int (*fl_signal_service)(enum fl_signal_op, int, int);
void fl_bind_signal_service(fl_signal_service);
// Prefix of ARM64 kernel_siginfo, through the fault union member.
struct fl_memcheck_info {
    int signo, error, code, padding;
    unsigned long long address;
};
_Static_assert(sizeof(struct fl_memcheck_info) == 24, "ARM64 siginfo prefix");
typedef int (*fl_memcheck_service)(int, const struct fl_memcheck_info *);
void fl_bind_memcheck_service(fl_memcheck_service);
struct kernel_siginfo;
int liblinux_send_memcheck_signal(int, int, struct kernel_siginfo *);
int fl_route_signal(enum fl_signal_op, int, int);
void liblinux_pal_process_signal(int, int);
void liblinux_pal_process_signal_with_pid(int, int);
int liblinux_pal_signal_isignored(int, int);
unsigned int fl_virtual_cpu(unsigned int limit);
int liblinux_register_ipi_handler(int, int (*)(int, void *), unsigned);
int liblinux_unregister_ipi(int, unsigned);
int liblinux_pal_irq_set_affinity_hint(unsigned long, unsigned long);
int fl_dispatch_irq(unsigned long, void (*)(void *), void *);
int liblinux_pal_smp_call_cpu(int, unsigned);
// Register before starting the kernel. The loaded core must outlive its workers.
int fl_cpu_context_bind(int (*setup)(void));
int lnxbase_vtimer_init(void (*handler)(void), void (*setup)(void), uint32_t cpu_mask);
int lnxbase_vtimer_set_next_event(int expires_ns);
int fl_queue_cpu_work(unsigned, void (*)(void *), void *);
void lnxbase_invoke_on_cpu(unsigned, void (*)(void *), void *);

struct task_struct;
int liblinux_pal_thread_create_task_init(void *(*)(void *), void *, liblinux_pal_thread_handle_t *,
                                         struct task_struct *,
                                         void (*)(struct task_struct *, liblinux_pal_thread_handle_t *));
_Noreturn void liblinux_pal_thread_exit_ex(void *);
int liblinux_pal_thread_join_ex(const liblinux_pal_thread_handle_t *, void **);
unsigned long long liblinux_pal_thread_sched_cref(void);
int liblinux_pal_is_thread_ctx(void);
int liblinux_pal_sched_setaffinity(int, unsigned long);
int liblinux_pal_thread_setaffinity(const liblinux_pal_thread_handle_t *, unsigned long);
int liblinux_pal_thread_getaffinity(const liblinux_pal_thread_handle_t *, unsigned long *);
int fl_online_mask(unsigned long *);
int fl_worker_mask(unsigned long *, unsigned);
void liblinux_pal_thread_set_slv(const liblinux_pal_thread_handle_t *, unsigned);
void liblinux_pal_thread_set_task_boost(const liblinux_pal_thread_handle_t *, int);
void liblinux_pal_thread_dump(int);
int fl_kthread_setname(const liblinux_pal_thread_handle_t *, const char *, unsigned long);

#include <stdbool.h>
void fl_freezer_request(bool);
unsigned fl_freezer_parked(void);
int liblinux_pal_thread_set_freezable(void);
bool liblinux_pal_thread_freezing(void);
int liblinux_pal_thread_try_to_freeze(void);
void liblinux_pal_thread_freezer_count(bool, bool);

// Supervisor-assigned waiting priority, independent of Zircon profiles.
unsigned fl_worker_normal_profile(unsigned);
enum { FL_SCHED_PROFILES = 16, FL_SCHED_PROFILE_HANDLE_BASE = 32 };
unsigned fl_sched_priority_profile(int);
unsigned fl_sched_profile_slot_handle(unsigned);
void fl_sched_adopt_profile(unsigned, unsigned);
int fl_lock_qos_apply(unsigned long long, unsigned, unsigned, unsigned);
int fl_lock_qos_set(unsigned);
unsigned liblinux_pal_thread_get_qos(void);
int liblinux_pal_thread_sched_trans(unsigned long long, unsigned long long, bool);

void liblinux_pal_set_iowait(void);
void liblinux_pal_clr_iowait(void);
struct fl_io_wait {
    unsigned long caller;
    unsigned long long elapsed_ns;
    bool pending;
};
struct fl_io_wait fl_io_wait_read(void);

void current_thread_name_fill(char *, unsigned);
int liblinux_pal_query_main_thread(int, int *, char *, unsigned);
unsigned long long liblinux_pal_current_mm(void);
int fl_supervisor_bind(int);
int liblinux_process_pid(void);
int hm_actv_local_thread_vpid_of(void);

int fl_worker_profiles_init(unsigned resource);
int liblinux_pal_set_user_nice(int tid, int nice);
int liblinux_pal_thread_setscheduler(const liblinux_pal_thread_handle_t *, int, int);

// A trusted worker owns both handles for the duration of the binding.
int fl_bind_resume_profiles(unsigned normal, unsigned resume);
int liblinux_pal_thread_set_vip_prio(const liblinux_pal_thread_handle_t *, int priority);
int liblinux_pal_thread_set_vip_prio_by_tid(int tid, int priority);

// Selected by the supervisor. Frequency is in kHz. The optional policy
// callback evaluates the current activation, never a guest-supplied UID.
struct fl_cpu_khz {
    unsigned current, maximum, hardware_maximum;
};
typedef int (*fl_cpu_query)(unsigned, struct fl_cpu_khz *);
int fl_cpu_stats_bind(unsigned info_resource);
void fl_cpu_policy_bind(fl_cpu_query, bool (*allowed)(void));
unsigned liblinux_pal_cpufreq_quick_get(unsigned);
unsigned liblinux_pal_cpufreq_quick_get_max(unsigned);
unsigned liblinux_pal_cpufreq_quick_get_hw_max(unsigned);
bool liblinux_pal_get_freq_privileged_user(void);
unsigned long long liblinux_pal_get_cpu_idle_time(unsigned, unsigned long long *, int);
int liblinux_pal_suspend_cnt_read(int *);
void fl_platform_resume(void);
