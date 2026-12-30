// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// PA_USER0 48..54 are occupied by FunctionFS, inet, kmsg, volume and packages.
#define FL_VTEST_SLOT 55u
#define FL_VTEST_SESSIONS 3u
// Ports 6 and 7 are the trace sink and the display control channel.
static inline unsigned fl_renderer_endpoint(unsigned i) {
    return 2 + i;
}
#define FL_VTEST_PATH "/dev/socket/fl-virgl"
#define FL_VTEST_STREAM 5u

#if FL_HOST_DISPLAY
#include <string.h>
#include <stdint.h>
// Stream IDs are private to a port. Give each incarnation a distinct
// diagnostic number, including replacement compositor processes.
static inline uint32_t fl_renderer_session(unsigned slot, uint32_t id) {
    if (slot >= FL_VTEST_SESSIONS || !id || id > UINT32_MAX / FL_VTEST_SESSIONS) return 0;
    return (id - 1) * FL_VTEST_SESSIONS + slot + 1;
}
// Fixed SELinux labels, separate vtest hosts and resource namespaces.
// Never route a client to the compositor's stream or to the control port.
static inline int fl_renderer_slot(const char *label, unsigned uid) {
    if (uid == 1003 && !strcmp(label,"u:r:render_service:s0")) return 0;
    if (uid < 10000 || strncmp(label,"u:r:",4)) return -1;
    if (!strcmp(label,"u:r:sceneboard_hap:s0")) return 1;
    // Only application domains may open a virtual screen. Do not expose
    // the control protocol, the desktop transport or the RS resource IDs.
    size_t n = strlen(label);
    if (n > 11 && !strcmp(label+n-7,"_hap:s0") &&
        strspn(label+4,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == n-7)
        return 2;
    return -1;
}
#endif
