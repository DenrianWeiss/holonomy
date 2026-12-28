/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * An activation can be descheduled by Zircon after checking a virtual CPU.
 * Reserve the slot before touching Linux per-CPU state. Contenders yield to
 * the owner, then re-read their CPU in case the logical affinity changed.
 * Nested disables stay in the vendor's activation-local preempt count.
 */
static __always_inline void __preempt_process_disable(struct preempt_info *pi)
{
    for (;;) {
        int expected = 0;
        u32 cpu;

        __set_preempt_disabled(pi);
        cpu = __get_preempt_cpuid(pi);
        if (__atomic_compare_exchange_n(&__preempt_disabled[cpu], &expected, 1,
                                        false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            pi->reserved = cpu + 1;
            return;
        }
        kernel_thread_preempt_disable();
    }
}

static __always_inline void __preempt_process_enable(struct preempt_info *pi)
{
    /* A boot task may start with a nonzero initial preempt count. */
    u32 slot = pi->reserved;
    if (slot) {
        pi->reserved = 0;
        __atomic_store_n(&__preempt_disabled[slot - 1], 0, __ATOMIC_RELEASE);
    }
    __set_preempt_enabled(pi);
    if (unlikely(__test_preempt_need_resched(pi))) {
        kernel_thread_preempt_enable();
        __clear_preempt_need_resched(pi);
    }
}
