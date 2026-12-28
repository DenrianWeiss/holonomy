// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

// Send the first handle sample immediately. Subsequent samples use fixed
// monotonic slots. A slow serial write must not synchronize every runner on
// the wakeup following a stall. The multiplier spreads consecutive PIDs
// over the entire 15s period (golden ratio, rounded in nanoseconds).
static inline int64_t probe_cache_deadline(int64_t now, unsigned pid) {
    const int64_t period = 15000000000LL;
    int64_t phase = ((int64_t)pid * 9270509831LL) % period;
    int64_t delta = phase - now % period;
    return now + (delta > 0 ? delta : period + delta);
}

// Pace only observer threads outside the process gate. No relative sleeps:
// time spent formatting or blocked in the console already counts towards
// the budget. Bound extra delay below the 1s gap to the next BBox tick.
static inline int64_t probe_emit_deadline(int64_t start, unsigned rows, unsigned batch) {
    unsigned step = rows / batch;
    return start + (step < 64 ? step : 64) * 8000000LL;
}
