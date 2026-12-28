// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

// Monotonic nanoseconds, 30..120 Hz. Keep the phase of the previous deadline
// within the current second. Round absolute ticks, not individual periods.
static inline int64_t fb_deadline(int64_t last, int64_t now, unsigned hz) {
    const int64_t second = 1000000000;
    int64_t tick = (last % second) * hz / second;
    int64_t origin = last - (tick * second + hz - 1) / hz;
    // The next tick must follow last strictly, but a tick due now is usable.
    // Count complete seconds separately to avoid multiplying uptime by hz.
    int64_t after = now > last ? now - 1 : last;
    int64_t elapsed = after - origin;
    int64_t index = (elapsed % second) * hz / second + 1;
    int64_t delta = (index * second + hz - 1) / hz - elapsed % second;
    return after > INT64_MAX - delta ? INT64_MAX : after + delta;
}
