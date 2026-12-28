// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// Report only the DHCP message type and presence of routing options. Never log addresses,
// names or payload. Restrict the probe to complete, unfragmented IPv4 frames.
enum { FL_DHCP_MASK = 1, FL_DHCP_ROUTER = 2, FL_DHCP_DNS = 4, FL_DHCP_ROUTES = 8 };
static inline unsigned fl_dhcp_options(const uint8_t *frame, size_t len, unsigned *options) {
    *options = 0;
    if (len < 14)
        return 0;
    size_t base = frame[12] == 0x81 && frame[13] == 0 ? 18 : 14;
    if (len < base + 20 || frame[base-2] != 8 || frame[base-1])
        return 0;
    const uint8_t *ip = frame + base;
    size_t total = ip[2] * 256u + ip[3], ihl = (ip[0] & 15) * 4;
    if (ip[0] >> 4 != 4 || ihl < 20 || total > len - base || total < ihl + 248 ||
        ip[9] != 17 || (ip[6] & 0x3f) || ip[7])
        return 0;
    const uint8_t *udp = ip + ihl;
    size_t bytes = udp[4] * 256u + udp[5];
    if (bytes < 248 || bytes > total - ihl || udp[0] || udp[2] ||
        !((udp[1] == 67 && udp[3] == 68) || (udp[1] == 68 && udp[3] == 67)) ||
        memcmp(udp + 244, "\x63\x82\x53\x63", 4))
        return 0;
    unsigned kind = 0;
    for (size_t i = 248; i < bytes;) {
        unsigned tag = udp[i++];
        if (!tag)
            continue;
        if (tag == 255 || i == bytes)
            break;
        unsigned n = udp[i++];
        if (n > bytes - i)
            break;
        if (tag == 53 && n == 1 && !kind)
            kind = udp[i];
        if (tag == 1 && n == 4)
            *options |= FL_DHCP_MASK;
        if ((tag == 3 || tag == 6) && n && !(n % 4))
            *options |= tag == 3 ? FL_DHCP_ROUTER : FL_DHCP_DNS;
        if ((tag == 121 || tag == 249) && n >= 5)
            *options |= FL_DHCP_ROUTES;
        i += n;
    }
    return kind;
}

static inline unsigned fl_dhcp_kind(const uint8_t *frame, size_t len) {
    unsigned options;
    return fl_dhcp_options(frame, len, &options);
}
