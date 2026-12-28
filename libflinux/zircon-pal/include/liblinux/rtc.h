// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <zircon/types.h>

// A board may supply an RTC sampled alongside the Zircon monotonic clock.
// The backend remains installed for the lifetime of the supervisor.
struct fl_rtc_backend {
    int (*sample)(int64_t *real_ns, int64_t *mono_ns);
    int (*program)(unsigned long utc_seconds);
};
int fl_rtc_bind(const struct fl_rtc_backend *);
int fl_rtc_bind_epoch(uint64_t seconds);
int fl_rtc_sample(int64_t *real_ns, int64_t *mono_ns);
int fl_rtc_program(unsigned long utc_seconds);
int fl_rtc_wait_handle(zx_handle_t *out);
// HarmonyOS 7 Linux UAPI include/uapi/linux/time.h.
#define FL_CLOCK_POWEROFF_ALARM 12
int fl_rtc_poweroff_alarm(int64_t wall_seconds);
int fl_rtc_alarm_available(int clock_id);

// Per-boot guest wall clock. Adjustments never write the RTC or host clock.
#ifndef __cplusplus
struct fl_clock_state {
    _Atomic int64_t adjustment;
    _Atomic uint64_t zone;
};
void fl_clock_attach(struct fl_clock_state *);
#endif
int fl_realtime_sample(int64_t *real_ns, int64_t *mono_ns);
int fl_realtime_update(const int64_t *real_ns, const int zone[2]);
void fl_realtime_zone(int zone[2]);
int fl_rtc_continuous_guest(void);
