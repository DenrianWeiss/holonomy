// Rate-limited pre-exec failure trace shared by files.c and init.c units.
// Uses only stack buffers and zx_debug_write (same mechanism as LOG), so it
// takes no userspace lock and is safe immediately after fork without gate.
#ifndef FL_SANDBOX_BIND_PREEXEC_H
#define FL_SANDBOX_BIND_PREEXEC_H
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <zircon/syscalls.h>

static void sb_preexec_fail(const char *stage, long rc, const char *detail) {
    static _Atomic unsigned slots[64];
    unsigned h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)stage; *p; ++p)
        h = (h ^ *p) * 16777619u;
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    unsigned slot = (h ^ pid * 2654435761u) & 63u;
    unsigned n = atomic_fetch_add_explicit(&slots[slot], 1, memory_order_relaxed) + 1;
    if (n > 2 && (n & (n - 1)))
        return;
    char line[256];
    int w = snprintf(line, sizeof line, "FL_PREEXEC_FAIL pid=%u stage=%.32s rc=%ld detail=%.140s\n",
                     pid, stage ? stage : "unknown", rc,
                     detail && *detail ? detail : "-");
    if (w > 0)
        zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
}

// A missing MS_BIND source returns -ENOENT to the mount(2) caller, which decides
// whether that entry is optional (OH appspawn check-action-status defaults false).
// Keep those non-fatal skips out of FL_PREEXEC_FAIL and bound the diagnostic volume.
static __attribute__((unused)) void sb_preexec_skip(const char *reason, long rc, const char *detail) {
    static _Atomic unsigned skip_n;
    unsigned n = atomic_fetch_add_explicit(&skip_n, 1, memory_order_relaxed) + 1;
    if (n > 12 && (n & (n - 1)))
        return;
    char line[256];
    int w = snprintf(line, sizeof line, "FL_SB_SKIP reason=%.32s rc=%ld path=%.180s\n",
                     reason ? reason : "optional", rc,
                     detail && *detail ? detail : "-");
    if (w > 0)
        zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
}
#endif
