// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/rtc.h>
#include <liblinux/fl_port.h>
#include <pthread.h>
#include <stdatomic.h>
#include <zircon/syscalls.h>

#define NS 1000000000LL
static _Atomic(const struct fl_rtc_backend *) active;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int64_t offset;
static zx_handle_t timer;

static int epoch_sample(int64_t *real, int64_t *mono) {
    if (fl_monotonic_ns(mono))
        return -5;
    if (*mono > INT64_MAX - offset)
        return -75;
    *real = offset + *mono;
    return 0;
}

static int epoch_program(unsigned long seconds) {
    if (seconds > INT64_MAX / NS)
        return -75;
    pthread_mutex_lock(&lock);
    zx_status_t status = ZX_OK;
    if (!seconds) {
        if (timer)
            status = zx_timer_cancel(timer);
    } else {
        if (!timer)
            status = zx_timer_create(ZX_TIMER_SLACK_CENTER, ZX_CLOCK_MONOTONIC, &timer);
        if (!status) {
            int64_t deadline = (int64_t)seconds * NS - offset;
            status = zx_timer_set(timer, deadline > 0 ? deadline : 0, 0);
        }
    }
    pthread_mutex_unlock(&lock);
    return status ? -5 : 0;
}
static const struct fl_rtc_backend epoch_clock = {epoch_sample, epoch_program};

int fl_rtc_bind(const struct fl_rtc_backend *b) {
    if (!b || !b->sample || !b->program)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = atomic_load(&active) ? -16 : 0;
    if (!rc)
        atomic_store(&active, b);
    pthread_mutex_unlock(&lock);
    return rc;
}

int fl_rtc_bind_epoch(uint64_t seconds) {
    if (seconds > 9000000000ULL)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = atomic_load(&active) ? -16 : 0;
    if (!rc) {
        offset = (int64_t)seconds * NS;
        atomic_store(&active, &epoch_clock);
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int fl_rtc_sample(int64_t *real, int64_t *mono) {
    const struct fl_rtc_backend *b = atomic_load(&active);
    if (!real || !mono || real == mono)
        return -22;
    if (!b)
        return -19;
    int rc = b->sample(real, mono);
    if (!rc && (*real < 0 || *mono < 0))
        return -34;
    return rc;
}

int fl_rtc_program(unsigned long seconds) {
    const struct fl_rtc_backend *b = atomic_load(&active);
    return b ? b->program(seconds) : -19;
}

int fl_rtc_wait_handle(zx_handle_t *out) {
    if (!out)
        return -22;
    *out = ZX_HANDLE_INVALID;
    pthread_mutex_lock(&lock);
    int rc = !timer ? -2 : zx_handle_duplicate(timer, ZX_RIGHT_WAIT, out) ? -5 : 0;
    pthread_mutex_unlock(&lock);
    return rc;
}

// A standalone runner has a private clock until its process table attaches.
// Each process in an integrated boot maps the same supervisor-only state.
static struct fl_clock_state private_clock;
static struct fl_clock_state *wall = &private_clock;
void fl_clock_attach(struct fl_clock_state *state) {
    wall = state;
}
int fl_rtc_continuous_guest(void) {
    return atomic_load(&active) == &epoch_clock;
}
int fl_rtc_alarm_available(int clock_id) {
    // Power-off alarms have a separate RTC program operation. Normal alarm
    // clocks still require continuous guest execution across the interval.
    return clock_id == FL_CLOCK_POWEROFF_ALARM ? atomic_load(&active) != NULL :
                                               fl_rtc_continuous_guest();
}
// Huawei kernel/time/alarmtimer.c set_power_on_alarm(). The wake register
// belongs to the RTC, independent of the lifetime of the calling timerfd.
// On a virtual board it signals a Zircon timer, never a host power event.
int fl_rtc_poweroff_alarm(int64_t wall_seconds) {
    if (wall_seconds < 0)
        return -22;
    if (!wall_seconds)
        return fl_rtc_program(0);
    int64_t rtc, mono, real;
    int rc = fl_rtc_sample(&rtc, &mono);
    if (rc)
        return rc;
    if (__builtin_add_overflow(rtc, atomic_load(&wall->adjustment), &real) || real < 0)
        return -75;
    int64_t delta = wall_seconds - real / NS;
    int64_t lead = delta < 60 ? 15 : delta - 60;
    if (lead > INT64_MAX / NS - rtc / NS)
        return -75;
    return fl_rtc_program((unsigned long)(rtc / NS + lead));
}
int fl_realtime_sample(int64_t *real, int64_t *mono) {
    int rc = fl_rtc_sample(real, mono);
    if (rc)
        return rc;
    if (__builtin_add_overflow(*real, atomic_load(&wall->adjustment), real) || *real < 0)
        return -75;
    return 0;
}
void fl_realtime_zone(int zone[2]) {
    uint64_t current = atomic_load(&wall->zone);
    zone[0] = current ? (int)(uint32_t)current - 901 : 0;
    zone[1] = (int)(current >> 32);
}
int fl_realtime_update(const int64_t *real, const int zone[2]) {
    if ((real && *real < 0) || (zone && (zone[0] < -900 || zone[0] > 900)))
        return -22;
    int64_t base = 0, mono = 0;
    if (real) {
        int rc = fl_rtc_sample(&base, &mono);
        if (rc)
            return rc;
        if (*real < mono)
            return -22;
    }
    if (zone) {
        // Offset encoding keeps the all-zero initial VMO distinct from UTC.
        uint64_t tz = (uint32_t)(zone[0] + 901) | ((uint64_t)(uint32_t)zone[1] << 32);
        if (!atomic_exchange(&wall->zone, tz) && !real)
            atomic_fetch_add(&wall->adjustment, (int64_t)zone[0] * 60 * NS);
    }
    if (real)
        atomic_store(&wall->adjustment, *real - base);
    return 0;
}
