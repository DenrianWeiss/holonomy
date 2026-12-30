#include "../ipc/virgl.h"
// SPDX-License-Identifier: GPL-2.0-only
#include <zircon/processargs.h>
// The launcher owns the UDC transport. Only the hub receives stream handles.
// ZX_USER_SIGNAL_0 and _1 are mutually exclusive live/disconnected states.
static zx_handle_t gadget_streams[2];
static zx_handle_t fl_gadget_stream(unsigned which) {
    return which < 2 ? gadget_streams[which] : 0;
}
static int fl_gadget_connected(unsigned which) {
    zx_handle_t s = fl_gadget_stream(which);
    zx_signals_t seen = 0;
    return s && !zx_object_wait_one(s, ZX_USER_SIGNAL_0 | ZX_SOCKET_PEER_CLOSED, 0, &seen)
             && !(seen & ZX_SOCKET_PEER_CLOSED) && (seen & ZX_USER_SIGNAL_0);
}
static void fl_ffs_connection(unsigned which, int online);
static int gadget_monitor(void *arg) {
    unsigned i = (uintptr_t)arg;
    int online = 0;
    for (;;) {
        zx_signals_t seen;
        zx_signals_t change = online ? ZX_USER_SIGNAL_1 : ZX_USER_SIGNAL_0;
        if (zx_object_wait_one(gadget_streams[i], change | ZX_SOCKET_PEER_CLOSED, ZX_TIME_INFINITE, &seen)
            || (seen & ZX_SOCKET_PEER_CLOSED))
            break;
        online = !online;
        fl_ffs_connection(i, online);
    }
    if (online)
        fl_ffs_connection(i, 0);
    return 0;
}
// A renderer has exactly one stateful stream. The hub transfers its handle
// once and never lends a second client the same renderer context.
static _Atomic zx_handle_t vtest_stream[FL_VTEST_SESSIONS];
#if FL_HOST_DISPLAY
#include "virgl-mux.inc"
#endif
static int gadget_start(void) {
    zx_handle_t bundle = zx_take_startup_handle(PA_HND(PA_USER0, FL_VTEST_SLOT));
    if (bundle) {
        zx_handle_t streams[FL_VTEST_SESSIONS];
        uint32_t n = 0;
        int rc = zx_channel_read(bundle, 0, NULL, streams, 0, FL_VTEST_SESSIONS, NULL, &n);
        zx_handle_close(bundle);
        if (rc) return rc;
        for (unsigned i = 0; i < n; ++i)
            atomic_store(&vtest_stream[i], streams[i]);
    }
    if (atomic_load(&vtest_stream[0])) {
        static const char note[] = "FL_VTEST startup stream received\n";
        zx_debug_write(note, sizeof note - 1);
    }
    for (unsigned i = 0; i < 2; ++i)
        gadget_streams[i] = zx_take_startup_handle(PA_HND(PA_USER0, 48 + i));
    for (unsigned i = 0; i < 2; ++i) {
        if (!gadget_streams[i])
            continue;
        thrd_t worker;
        if (thrd_create(&worker, gadget_monitor, (void *)(uintptr_t)i) != thrd_success)
            return -ENOMEM;
        thrd_detach(worker);
    }
    return 0;
}
