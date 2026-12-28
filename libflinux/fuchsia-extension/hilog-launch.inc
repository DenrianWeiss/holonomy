// SPDX-License-Identifier: GPL-2.0-only
// Pass a write-only debuglog to each supervisor, never a system resource.
#include <zircon/syscalls/resource.h>
#ifdef FL_TRACE_PORT_ENABLED
#include "trace-port.h"
_Static_assert(FL_TRACE_SLOT >= FL_VTEST_SLOT + FL_VTEST_SESSIONS, "distinct trace slot");
#endif
enum { FL_HILOG_SLOT = 14 };
_Static_assert(FL_HILOG_SLOT >= MC_HANDLE_BASE + MC_LEVELS && FL_HILOG_SLOT < CG_CPU_BASE,
               "dedicated PA_USER0 slot");
static zx_handle_t hilog_sink;
#if defined(FL_CORE_LAUNCH) && !defined(FL_CHILD)
void fl_hilog_init(zx_handle_t system) {
    zx_handle_t resource;
    if (!zx_resource_create(system, ZX_RSRC_KIND_SYSTEM, ZX_RSRC_SYSTEM_DEBUGLOG_BASE,
                            1, "hilog", 5, &resource)) {
        zx_handle_t log;
        if (!zx_debuglog_create(resource, 0, &log))
            hilog_sink = log;
        zx_handle_close(resource);
    }
}
#else
// Child logging and fork share this handle under the guest gate.
// A standalone board may supply the same slot at process startup.
static int hilog_taken;
#endif
zx_handle_t fl_hilog_sink(void) {
#if !defined(FL_CORE_LAUNCH) || defined(FL_CHILD)
    if (!hilog_taken) {
        hilog_taken = 1;
        zx_handle_t log = zx_take_startup_handle(PA_HND(PA_USER0, FL_HILOG_SLOT));
        if (log) {
            zx_handle_t writer;
            if (!zx_handle_replace(log, ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE | ZX_RIGHT_WRITE,
                                   &writer))
                hilog_sink = writer;
        }
    }
#endif
    return hilog_sink;
}
static void fl_hilog_launch(zx_handle_t *hs, unsigned *ids, unsigned *count) {
#ifdef FL_TRACE_PORT_ENABLED
    // The HiLog bridge already falls back to zx_debug_write without a
    // debuglog. Reuse that handle budget for a write-only trace socket.
    zx_handle_t writer = atomic_load(&fl_trace_writer);
    if (writer) {
        hs[*count] = writer;
        ids[(*count)++] = PA_HND(PA_USER0, FL_TRACE_SLOT);
        return;
    }
#endif
    zx_handle_t log = fl_hilog_sink();
    if (log) {
        hs[*count] = log;
        ids[(*count)++] = PA_HND(PA_USER0, FL_HILOG_SLOT);
    }
}
