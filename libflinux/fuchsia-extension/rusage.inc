// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 kernel/sys.c and kernel/exit.c. Zircon exposes scheduled
// duration, not a user/system split. As in /proc/stat for guest tasks,
// attribute that duration to utime. Do not charge helper threads.
struct fl_usage_sample { uint64_t ns, max_kib; };
struct fl_rusage {
    int64_t sec, usec, sys_sec, sys_usec, maxrss, remaining[13];
};
_Static_assert(sizeof(struct fl_rusage) == 144, "ARM64 struct rusage");
static struct fl_usage_sample reaped_usage;

static void add_usage(struct fl_usage_sample *sum, struct fl_usage_sample value) {
    sum->ns = value.ns > UINT64_MAX - sum->ns ? UINT64_MAX : sum->ns + value.ns;
    if (value.max_kib > sum->max_kib)
        sum->max_kib = value.max_kib;
}
static int copy_usage(uintptr_t dst, struct fl_usage_sample sample) {
    struct fl_rusage out = {.sec = sample.ns / 1000000000,
                            .usec = sample.ns % 1000000000 / 1000,
                            .maxrss = sample.max_kib};
    return __arch_copy_to_user((void *)dst, &out, sizeof out) ? -14 : 0;
}
static struct fl_usage_sample child_sample(unsigned child, zx_handle_t handle);
static void finish_usage(void);
