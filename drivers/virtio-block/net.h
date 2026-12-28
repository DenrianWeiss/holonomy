// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

// MTU 1500, Ethernet plus optional VLAN, without FCS. One pump owns both
// queues. Poll info at startup and periodically for link or device changes.
enum { FL_VNET_MAX = 1518 };
int fl_vnet_info(uint8_t mac[6]); // 1 up, 0 down, -ENODEV absent, negative error otherwise
// Positive frame length on success, 0 for backpressure or no input.
// A negative RX size/protocol error consumes one malformed frame.
int fl_vnet_tx(const void *frame, size_t len);
int fl_vnet_rx(void *frame, size_t capacity);
int fl_vnet_stop(void); // only after joining the pump
