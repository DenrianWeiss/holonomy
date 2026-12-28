// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Implemented by the guest-side TC adapter, not the native TA process.
unsigned long __arch_copy_from_user(void *, const void *, unsigned long);
unsigned long __arch_copy_to_user(void *, const void *, unsigned long);
#include <stdint.h>
int fl_monotonic_ns(int64_t *);
void lock_guest(void);
void unlock_guest(void);
unsigned fl_signal_reader(void);
