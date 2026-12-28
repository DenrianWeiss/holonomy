// SPDX-License-Identifier: GPL-2.0-only
#pragma once
struct liblinux_cred_ext {
    unsigned long long eff_caps;
    unsigned sel_sid;
};
_Static_assert(sizeof(struct liblinux_cred_ext) == 16, "liblinux ARM64 extended credentials");
// Supervisor only. SID is from the active kernel, not an AccessTokenID or
// an untrusted label. The policy must be immutable for the VM lifetime.
int fl_caps_domain(unsigned, unsigned long long);
int fl_caps_enter(unsigned, unsigned long long);
void fl_caps_leave(void);
// Runner guest thread credential binding for in-kernel capability checks.
void fl_caps_guest(unsigned long long, unsigned);
void fl_caps_reset_guest(void);
void liblinux_pal_get_cred_ext(struct liblinux_cred_ext *);
int liblinux_pal_cred_capable(unsigned, unsigned long long, int, unsigned);
int liblinux_pal_capable(int, unsigned);
