// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/ldk.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>

// Supervisor metadata, never device pages or guest addresses.
void *liblinux_pal_calloc(size_t count, size_t bytes) {
    return calloc(count, bytes);
}
void liblinux_pal_free(void *ptr) { free(ptr); }

// drivers/log/log_usertype.c polls until the platform publishes a type.
// Only accept the product profile observed in hw_defaults.para.
static atomic_uint log_type;
int fl_ldk_bind_log_version(const char *version) {
    if (!version || strcmp(version, "commercial"))
        return -22;
    unsigned uninit = 0;
    return atomic_compare_exchange_strong(&log_type, &uninit, 1) ? 0 : -16;
}
unsigned int liblinux_pal_get_log_usertype(void) {
    return atomic_load(&log_type);
}

void liblinux_pal_mutex_init(struct liblinux_pal_mutex_t *m) {
    *m = (struct liblinux_pal_mutex_t){0};
}
void liblinux_pal_mutex_destroy(struct liblinux_pal_mutex_t *m) {
    if (atomic_load(&m->lock) || atomic_load(&m->waiters))
        __builtin_trap();
}
int liblinux_pal_mutex_is_locked(struct liblinux_pal_mutex_t *m) {
    return atomic_load_explicit(&m->lock, memory_order_relaxed) != 0;
}
int liblinux_pal_mutex_trylock(struct liblinux_pal_mutex_t *m) {
    unsigned free_state = 0;
    if (!atomic_compare_exchange_strong_explicit(&m->lock, &free_state, 1,
                                                  memory_order_acquire, memory_order_relaxed))
        return -16;
    m->owner = zx_thread_self();
    return 0;
}

// 0 free, 1 acquired without contention, 2 acquired with possible sleepers.
// A slow-path owner always passes the wake to the next waiter.
void liblinux_pal_mutex_lock(struct liblinux_pal_mutex_t *m) {
    if (!liblinux_pal_mutex_trylock(m))
        return;
    atomic_fetch_add(&m->waiters, 1);
    while (atomic_exchange_explicit(&m->lock, 2, memory_order_acquire)) {
        int rc = zx_futex_wait((zx_futex_t *)&m->lock, 2, ZX_HANDLE_INVALID, ZX_TIME_INFINITE);
        if (rc && rc != ZX_ERR_BAD_STATE)
            __builtin_trap();
    }
    atomic_fetch_sub(&m->waiters, 1);
    m->owner = zx_thread_self();
}
void liblinux_pal_mutex_unlock(struct liblinux_pal_mutex_t *m) {
    if (m->owner != zx_thread_self())
        __builtin_trap();
    m->owner = 0;
    if (atomic_exchange_explicit(&m->lock, 0, memory_order_release) == 2 &&
        zx_futex_wake((zx_futex_t *)&m->lock, 1))
        __builtin_trap();
}

// Bind once at DSO load, before setup_arch. The edge pages can also hold
// initialized globals, so commit backing without ever clearing their data.
static uintptr_t bss_lo, bss_hi;
int fl_ldk_bss_bind(const void *start, const void *stop) {
    uintptr_t first = (uintptr_t)start, end = (uintptr_t)stop;
    if (!first || end <= first || end > UINTPTR_MAX - (zx_system_get_page_size() - 1))
        return -22;
    if (bss_lo)
        return -16;
    bss_lo = first;
    bss_hi = end;
    return 0;
}
int liblinux_populate_bss(const void *start, const void *stop) {
    uintptr_t first = (uintptr_t)start, end = (uintptr_t)stop;
    if (!bss_lo || first < bss_lo || end > bss_hi || first >= end)
        return -22;
    uintptr_t mask = zx_system_get_page_size() - 1;
    first &= ~mask;
    end = (end + mask) & ~mask;
    return zx_vmar_op_range(zx_vmar_root_self(), ZX_VMAR_OP_COMMIT,
                            first, end - first, NULL, 0) ? -12 : 0;
}

// Huawei init/main.c uses DFX nanoseconds and separately passes a
// truncated millisecond value to set_boot_time_keypoint.
unsigned long long dfx_getcurtime(void) {
    return zx_clock_get_monotonic();
}
static struct liblinux_pal_mutex_t boot_lock;
static struct fl_boot_record records[64];
static unsigned nr_records;
static int boot_done;

void boot_record(const char *event) {
    if (!event)
        return;
    liblinux_pal_mutex_lock(&boot_lock);
    if (!boot_done && nr_records < 64) {
        struct fl_boot_record *entry = &records[nr_records++];
        entry->ns = dfx_getcurtime();
        snprintf(entry->event, sizeof entry->event, "%.127s", event);
        const char end[] = "[INFOR]_wm_boot_animation_done";
        boot_done = !strncmp(entry->event, end, sizeof end - 1);
    }
    liblinux_pal_mutex_unlock(&boot_lock);
}
int fl_boot_record_read(unsigned index, struct fl_boot_record *entry) {
    if (!entry)
        return -22;
    liblinux_pal_mutex_lock(&boot_lock);
    int rc = index < nr_records ? 0 : -2;
    if (!rc)
        *entry = records[index];
    liblinux_pal_mutex_unlock(&boot_lock);
    return rc;
}
void set_boot_time_keypoint(unsigned short stage, int step, unsigned short time, unsigned short value) {
    char line[128];
    int n = snprintf(line, sizeof line, "FL_BOOT stage=%u step=%d ms=%u value=%u\n",
                     (unsigned)stage, step, (unsigned)time, (unsigned)value);
    if (n > 0 && n < (int)sizeof line)
        zx_debug_write(line, n);
}
int do_boottime_initcall(int (*fn)(void)) {
    if (!fn)
        return -22;
    unsigned long long start = dfx_getcurtime();
    int rc = fn();
    unsigned long long elapsed = dfx_getcurtime() - start;
    // Retain the threshold in hw_boottime.c but report exact microseconds.
    if ((elapsed >> 10) > 50000) {
        char line[128];
        snprintf(line, sizeof line, "[WARNING] initcall rc=%d %llu usecs", rc, elapsed / 1000);
        boot_record(line);
    }
    return rc;
}
