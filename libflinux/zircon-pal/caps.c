// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/caps.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <zircon/syscalls.h>

#define LINUX_CAPS ((1ULL << 41) - 1)
static _Thread_local struct liblinux_cred_ext active;
static _Thread_local struct liblinux_cred_ext guest_active;
static _Thread_local unsigned guest_bound, override_active;
struct domain {
    unsigned sid;
    unsigned long long allowed;
};
// Publish immutable entries. Non-preemptible Linux callers cannot take
// the libsepol lock or allocate while checking an already-open file.
static struct domain domains[1024];
static _Atomic unsigned count;
static pthread_mutex_t registration = PTHREAD_MUTEX_INITIALIZER;
static const struct domain *lookup(unsigned sid) {
    unsigned n = atomic_load_explicit(&count, memory_order_acquire);
    for (unsigned i = 0; i < n; ++i)
        if (domains[i].sid == sid)
            return &domains[i];
    return NULL;
}
int fl_caps_domain(unsigned sid, unsigned long long allowed) {
    if (!sid || (allowed & ~LINUX_CAPS))
        return -22;
    pthread_mutex_lock(&registration);
    const struct domain *old = lookup(sid);
    unsigned n = atomic_load_explicit(&count, memory_order_relaxed);
    int rc = 0;
    if (old)
        rc = old->allowed == allowed ? 0 : -17;
    else if (n == sizeof domains / sizeof *domains)
        rc = -28;
    else {
        domains[n] = (struct domain){sid, allowed};
        atomic_store_explicit(&count, n + 1, memory_order_release);
    }
    pthread_mutex_unlock(&registration);
    return rc;
}
void fl_caps_leave(void) {
    override_active = 0;
    active = guest_bound ? guest_active : (struct liblinux_cred_ext){0};
}
int fl_caps_enter(unsigned sid, unsigned long long effective) {
    if (!lookup(sid) || (effective & ~LINUX_CAPS))
        return -13;
    active = (struct liblinux_cred_ext){effective, sid};
    override_active = 1;
    return 0;
}
void fl_caps_guest(unsigned long long effective, unsigned sel_sid) {
    guest_active = (struct liblinux_cred_ext){effective & LINUX_CAPS, sel_sid};
    guest_bound = 1;
    if (!override_active)
        active = guest_active;
}
void fl_caps_reset_guest(void) {
    guest_active = (struct liblinux_cred_ext){0};
    guest_bound = 0;
    if (!override_active)
        active = (struct liblinux_cred_ext){0};
}
void liblinux_pal_get_cred_ext(struct liblinux_cred_ext *out) {
    if (out)
        *out = active;
}
int liblinux_pal_cred_capable(unsigned sid, unsigned long long effective, int cap, unsigned opts) {
    // Linux callers use !!result. Even a negative errno would grant access.
    const struct domain *domain = lookup(sid);
    if (!(opts & ~3u) && (unsigned)cap <= 40 &&
        (domain ? (effective & domain->allowed) : effective) & (1ULL << cap))
        return 1;
    if (!(opts & 1)) {
        static _Atomic unsigned denied_count;
        unsigned n = atomic_fetch_add_explicit(&denied_count, 1, memory_order_relaxed) + 1;
        if (n <= 64 || !(n & (n - 1))) {
            char line[128];
            int len = snprintf(line, sizeof line,
                               "FL_CAP denied cap=%d sid=%u eff=%llu opts=%u samples=%u\n",
                               cap, sid, (unsigned long long)effective, opts, n);
            if (len > 0)
                zx_debug_write(line, (size_t)len < sizeof line ? (size_t)len : sizeof line - 1);
        }
    }
    return 0;
}
int liblinux_pal_capable(int cap, unsigned opts) {
    if (active.sel_sid || (guest_bound && !override_active))
        return liblinux_pal_cred_capable(active.sel_sid, active.eff_caps, cap, opts);
    // Linux kernel threads run with init_cred's full capability set; guest
    // syscall threads are bound via fl_caps_guest before any syscall runs.
    if (!override_active && !(opts & ~3u) && (unsigned)cap <= 40)
        return 1;
    return liblinux_pal_cred_capable(active.sel_sid, active.eff_caps, cap, opts);
}
