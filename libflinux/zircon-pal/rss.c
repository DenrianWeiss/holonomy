// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/rss.h>
#include <stdatomic.h>
#include <threads.h>
#include <zircon/syscalls.h>

// The Huawei release call has no pid or token. Never replace a live report.
// Only handle operations run under the lock. Readers retain their own reference.
static atomic_flag busy = ATOMIC_FLAG_INIT;
static struct {
    zx_handle_t vmo;
    int pid;
    uint64_t length;
} report;
static void lock_report(void) {
    while (atomic_flag_test_and_set_explicit(&busy, memory_order_acquire))
        thrd_yield();
}
static void unlock_report(void) {
    atomic_flag_clear_explicit(&busy, memory_order_release);
}

int fl_publish_rss_report(int pid, const void *bytes, uint64_t size) {
    if (pid <= 0 || !size || !bytes)
        return -22;
    zx_handle_t vmo;
    if (zx_vmo_create(size, 0, &vmo))
        return -12;
    if (zx_vmo_write(vmo, bytes, 0, size)) {
        zx_handle_close(vmo);
        return -14;
    }
    lock_report();
    if (report.vmo) {
        unlock_report();
        zx_handle_close(vmo);
        return -16;
    }
    report.pid = pid;
    report.length = size;
    report.vmo = vmo;
    unlock_report();
    return 0;
}

int liblinux_pal_acquire_rss_killer_info(char *data, uint64_t size, uint64_t offset, int pid) {
    if (pid <= 0 || !data || !size)
        return -22;
    zx_handle_t vmo;
    int error = 0;
    lock_report();
    if (!report.vmo || report.pid != pid)
        error = -2;
    else if (offset > report.length || size > report.length - offset)
        error = -34;
    else if (zx_handle_duplicate(report.vmo, ZX_RIGHT_READ, &vmo))
        error = -12;
    unlock_report();
    if (error)
        return error;
    zx_status_t status = zx_vmo_read(vmo, data, offset, size);
    zx_handle_close(vmo);
    return status ? -14 : 0;
}

void liblinux_pal_release_rss_killer_info(void) {
    lock_report();
    zx_handle_t vmo = report.vmo;
    report.vmo = ZX_HANDLE_INVALID;
    report.pid = 0;
    report.length = 0;
    unlock_report();
    if (vmo)
        zx_handle_close(vmo);
}
