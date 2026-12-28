#!/bin/sh
# Only run in the disposable Kbuild tree. Replace HM raw-thread offsets,
# never change the Fuchsia libc thread pointer or the guest TLS register.
set -eu
base=arch/liblinux
# The startup task becomes the parent of kernel workers. The vendor TLS
# prefix lacks the action array copied by __init_sighand_kthread().
signal="$base/kernel/signal.c"
sed -i '/^struct __sighand_struct {$/,/^};$/d
    s/struct __sighand_struct/struct sighand_struct/g
    s/(struct sighand_struct \*)\&tls_sig/\&tls_sig/' "$signal"
grep -q 'static __thread struct sighand_struct tls_sig' "$signal"

# There is no HM secure monitor conduit in Zircon userspace. Return the
# architectural SMCCC_RET_NOT_SUPPORTED, including inline firmware calls.
# A board with a firmware broker will need a separate backend here.
asm="$base/kernel/smccc-call-arm64.S"
smccc=include/linux/arm-smccc.h
grep -Eq '^#define SMCCC_RET_NOT_SUPPORTED[[:space:]]+-1$' "$smccc"
test "$(grep -c 'svc[[:space:]]*#0x4200' "$asm")" = 2
test "$(grep -c 'svc[[:space:]]*#0x4200' "$smccc")" = 1
sed -i 's/svc[[:space:]]*#0x4200/movn x0, #0/g' "$asm" "$smccc"
sed -i '/^static inline void \*raw_get_current(void)/,/^# error "support ARM64 only"/c\
extern void *liblinux_pal_thread_get_my_data(void);\
extern int liblinux_pal_thread_set_my_data(const void *);\
static inline void *raw_get_current(void) { return liblinux_pal_thread_get_my_data(); }\
static inline void raw_set_current(struct task_struct *p) { liblinux_pal_thread_set_my_data(p); }\
#else\
# error "support ARM64 only"' "$base/include/asm/current.h"
sed -i '/^static inline struct actv_preempt_info \*raw_get_preempt(void)/,/^static inline void raw_set_preempt(/c\
extern struct actv_preempt_info *zircon_get_preempt(void);\
extern void zircon_set_preempt(struct actv_preempt_info *);\
static inline struct actv_preempt_info *raw_get_preempt(void) { return zircon_get_preempt(); }\
static inline void raw_set_preempt(struct actv_preempt_info *preempt)' "$base/include/asm/thread_info.h"
sed -i '/^static inline void raw_set_preempt(/,/^}/c\
static inline void raw_set_preempt(struct actv_preempt_info *p) { zircon_set_preempt(p); }' "$base/include/asm/thread_info.h"
grep -q 'return liblinux_pal_thread_get_my_data();' "$base/include/asm/current.h"
grep -q 'zircon_set_preempt(p);' "$base/include/asm/thread_info.h"
cp /port/zircon_ctx.c "$base/kernel/"
cp /port/zircon_tick.c "$base/kernel/"
cat >>"$base/kernel/Makefile" <<'END'

obj-y += zircon_ctx.o
obj-y += zircon_tick.o
CFLAGS_fork.o += -ffunction-sections -fdata-sections
CFLAGS_zircon_ctx.o += -ffunction-sections -fdata-sections
CFLAGS_zircon_tick.o += -ffunction-sections -fdata-sections
END

# TPIDRRO_EL0[63:56] is HongMeng-specific. Never index kernel per-CPU
# arrays with a host register. Use a stable logical ID for this activation.
header="$base/include/asm/preempt.h"
grep -q 'tpidrro_el0' "$header"
sed -i '/^#if defined(CONFIG_ARM64)$/,/^#elif defined(CONFIG_ARM32)$/ {
    /^static inline u32 __get_preempt_cpuid(/,/^}/c\
extern unsigned int fl_virtual_cpu(unsigned int limit);\
static inline u32 __get_preempt_cpuid(struct preempt_info *pi)\
{\
    return fl_virtual_cpu(NR_CPUS);\
}
}' "$header"
grep -q 'return fl_virtual_cpu(NR_CPUS);' "$header"
! grep -q 'tpidrro_el0' "$header"

if [ "${FL_VARIANT:-}" = verity ]; then
# The vendor overlay redefines __kuid_val after include_next. The already
# parsed uid_eq/gid_eq and validity helpers must see the real ID too.
sed -i 's/^#ifdef CONFIG_MULTIUSER$/#if defined(CONFIG_MULTIUSER) || defined(CONFIG_LIBLINUX)/' include/linux/uidgid.h
grep -q 'defined(CONFIG_LIBLINUX)' include/linux/uidgid.h
fi

# Keep the LDK timer wheel coherent across callback unlocks and budget yields.
sh /port/timer-wheel.sh
