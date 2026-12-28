// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/hung.h>
#include "hguard.h"
#include <dlfcn.h>

// Huawei liblinux's arch/liblinux/kernel/misc.c owns this exported scalar.
// No path or arbitrary symbol supplied by userspace reaches the kernel.
static unsigned long *hg_seconds;
static void hg_volume_bind(void *kernel) {
    hg_seconds = dlsym(kernel, "sysctl_hung_task_timeout_secs");
    if (hg_seconds) {
        unsigned long current = __atomic_load_n(hg_seconds, __ATOMIC_RELAXED);
        if (current > UINT32_MAX || fl_pal_hung_timeout((uint32_t)current))
            hg_seconds = NULL;
    }
}
static int hg_volume_control(uint64_t id, uint64_t offset, void *buf, size_t len) {
    if (!hg_seconds)
        return -EOPNOTSUPP;
    if (!buf || !hg_volume_valid(id, offset, len))
        return -EINVAL;
    if (id == HG_TIMEOUT_SET) {
        int rc = fl_pal_hung_timeout((uint32_t)offset);
        if (rc)
            return rc;
        __atomic_store_n(hg_seconds, (unsigned long)offset, __ATOMIC_RELAXED);
    }
    uint32_t value = __atomic_load_n(hg_seconds, __ATOMIC_RELAXED);
    memcpy(buf, &value, sizeof value);
    return 0;
}
