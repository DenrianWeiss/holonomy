// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
int liblinux_pal_copy_to_user(void *, const void *, unsigned long);
int liblinux_pal_copy_from_user(void *, const void *, unsigned long);
unsigned long __arch_copy_from_user(void *, const void *, unsigned long);
unsigned long __arch_copy_to_user(void *, const void *, unsigned long);
unsigned long liblinux_pal_get_time_us(void);
int fl_monotonic_ns(int64_t *);
long fl_console_write(int, const void *, unsigned long);
int liblinux_pal_copy_in_user(void *, const void *, unsigned long);
int liblinux_pal_strcpy_from_user(void *, const void *, unsigned long);
int liblinux_pal_get_random_bytes(void *, int);
int liblinux_pal_get_random_u32(uint32_t *);
int liblinux_pal_get_random_u64(uint64_t *);
unsigned long __clear_user(void *, unsigned long);
unsigned long __copy_in_user(void *, const void *, unsigned long);
long strncpy_from_user_nofault(char *, const void *, long);
struct liblinux_wchan_info;
int liblinux_pal_futex_timedwait_ex(volatile int *, int, unsigned long long, unsigned long,
                                    const struct liblinux_wchan_info *);
int liblinux_pal_futex_timedwait(volatile int *, int, unsigned long long, unsigned long);
int liblinux_pal_futex_wake(volatile int *);
int liblinux_pal_futex_wake_ex(volatile int *, unsigned);
int zircon_guest_wait_observed(uintptr_t, int, uint32_t, int64_t, void (*)(int));
int zircon_guest_wait(uintptr_t, int, uint32_t, int64_t);
int zircon_guest_wake(uintptr_t, uint32_t, uint32_t);
// Explicit FUTEX_PRIVATE_FLAG operations never touch the shared broker.
int zircon_guest_wake_local(uintptr_t, uint32_t, uint32_t);
// Caller holds guest gate and has verified a writable second word.
int zircon_guest_wake_op(uintptr_t, uint32_t, uintptr_t, uint32_t, uint32_t);
int zircon_guest_requeue(uintptr_t, uint32_t, uintptr_t, uint32_t, const int *);
// Mirrors devhost/include/lnxbase/lnxbase.h on ARM64.
struct lnxbase_clocksource {
    unsigned long long (*read)(void);
    uint32_t mult, shift;
};
const struct lnxbase_clocksource *lnxbase_default_clocksource(void);
