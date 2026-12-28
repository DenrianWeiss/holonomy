// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#if defined(__Fuchsia__) && defined(FL_CORE_IMAGES)
#include <liblinux/terminal.h>
#include <zircon/syscalls.h>
#endif

// The allocator publishes addresses that the composer consumes in another
// process. Only supervisors can access this part of the scanout VMO.
enum { FL_IOVA_COUNT = 1024 };
struct dpu_iova_ent {
    uint64_t task;
    unsigned owner, protect, refs;
    uint64_t koid, iova, size;
};
struct fl_iova_table {
    uint64_t busy;
    struct dpu_iova_ent entries[FL_IOVA_COUNT];
};
static inline uint64_t fl_iova_task(unsigned pid) {
#if defined(__Fuchsia__) && defined(FL_CORE_IMAGES)
    return ((uint64_t)fl_session_generation(pid) << 32) | pid;
#else
    return pid;
#endif
}
static inline int fl_iova_retired(uint64_t task) {
#if defined(__Fuchsia__) && defined(FL_CORE_IMAGES)
    int sid, group;
    return task >> 32 && (fl_iova_task((unsigned)task) != task ||
                          fl_session_query((unsigned)task, &sid, &group) == -3);
#else
    (void)task;
    return 0;
#endif
}
// Recover the registry when a process exits without completing close.
// Critical sections contain no guest access, logging, or Zircon calls.
static inline int fl_iova_lock(struct fl_iova_table *t, uint64_t task, int cleanup) {
    if (!task)
        return 0;
    unsigned retries = cleanup ? 128 : 0;
    for (unsigned i = 0; ; ++i) {
        uint64_t old = __atomic_load_n(&t->busy, __ATOMIC_RELAXED);
        if ((!old || (old != task && fl_iova_retired(old))) &&
            __atomic_compare_exchange_n(&t->busy, &old, task, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return 1;
        if (i == 4095) {
#if defined(__Fuchsia__) && defined(FL_CORE_IMAGES)
            if (retries) {
                --retries;
                zx_nanosleep(zx_clock_get_monotonic() + 50000);
                i = 0;
                continue;
            }
#else
            (void)retries;
#endif
            return 0;
        }
    }
}
static inline void fl_iova_unlock(struct fl_iova_table *t) {
    __atomic_store_n(&t->busy, 0, __ATOMIC_RELEASE);
}
static inline uint64_t fl_iova_lookup(struct fl_iova_table *t, uint64_t key, uint64_t task) {
    uint64_t koid = 0;
    if (!fl_iova_lock(t, task, 0))
        return 0;
    for (unsigned i = 0; i < FL_IOVA_COUNT; ++i) {
        const struct dpu_iova_ent *e = &t->entries[i];
        if (e->task && e->iova == key && !fl_iova_retired(e->task)) {
            koid = e->koid;
            break;
        }
    }
    fl_iova_unlock(t);
    return koid;
}
