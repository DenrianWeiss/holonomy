// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
enum { MC_NORMAL, MC_LOW, MC_MEDIUM, MC_CRITICAL, MC_OOM_EVENT, MC_LEVELS,
       MC_HANDLE_BASE = 9 };
enum { MC_NO_PASSTHROUGH, MC_HIERARCHY, MC_LOCAL };
enum { PSI_SOME, PSI_FULL, PSI_STATES };
#define PSI_PERIOD 2000000000ULL
#define PSI_FIXED_ONE 2048ULL
struct psi_stats {
    _Atomic unsigned sequence;
    _Atomic uint64_t total[PSI_STATES], averages[PSI_STATES][3];
    _Atomic uint64_t average_total[PSI_STATES], average_last, average_next;
    _Atomic unsigned nonidle, stalled, local_nonidle, local_stalled, expected, covered;
};
struct psi_snapshot {
    uint64_t total[PSI_STATES], averages[PSI_STATES][3];
};
static inline uint64_t psi_load(uint64_t load, unsigned decay, uint64_t active) {
    return (load * decay + active * (PSI_FIXED_ONE - decay)) / PSI_FIXED_ONE;
}
static inline void psi_average_sample(struct psi_stats *s, unsigned state, uint64_t sample,
                                      uint64_t period, unsigned missed) {
    static const unsigned decay[3] = {1677, 1981, 2034};
    uint64_t active = sample * 100 * PSI_FIXED_ONE / period;
    for (unsigned i = 0; i < 3; ++i) {
        uint64_t avg = atomic_load(&s->averages[state][i]);
        for (unsigned n = 0; n < missed; ++n)
            avg = psi_load(avg, decay[i], 0);
        atomic_store(&s->averages[state][i], psi_load(avg, decay[i], active));
    }
}
static inline void psi_stats_tick(struct psi_stats *s, uint64_t now, uint64_t delta,
                                  int some, int full) {
    if (some)
        atomic_fetch_add(&s->total[PSI_SOME], delta);
    if (full)
        atomic_fetch_add(&s->total[PSI_FULL], delta);
    uint64_t next = atomic_load(&s->average_next);
    if (!next) {
        atomic_store(&s->average_last, now);
        atomic_store(&s->average_next, now + PSI_PERIOD);
        return;
    }
    if (now < next)
        return;
    unsigned missed = (now - next) / PSI_PERIOD;
    uint64_t last = atomic_load(&s->average_last);
    uint64_t period = now - (last + missed * PSI_PERIOD);
    if (!period)
        period = PSI_PERIOD;
    for (unsigned state = 0; state < PSI_STATES; ++state) {
        uint64_t total = atomic_load(&s->total[state]);
        uint64_t previous = atomic_load(&s->average_total[state]);
        uint64_t sample = total > previous ? total - previous : 0;
        if (sample > period)
            sample = period;
        atomic_store(&s->average_total[state], previous + sample);
        psi_average_sample(s, state, sample, period, missed);
    }
    atomic_store(&s->average_last, now);
    atomic_store(&s->average_next, next + (missed + 1ULL) * PSI_PERIOD);
}
static inline void psi_stats_snapshot(const struct psi_stats *s, struct psi_snapshot *out) {
    for (;;) {
        unsigned before = atomic_load(&s->sequence);
        if (before & 1)
            continue;
        for (unsigned state = 0; state < PSI_STATES; ++state) {
            out->total[state] = atomic_load(&s->total[state]);
            for (unsigned i = 0; i < 3; ++i)
                out->averages[state][i] = atomic_load(&s->averages[state][i]);
        }
        unsigned after = atomic_load(&s->sequence);
        if (before == after)
            return;
    }
}
static inline int psi_format(char *buf, size_t size, const struct psi_snapshot *s) {
    int used = 0;
    for (unsigned state = 0; state < PSI_STATES; ++state) {
        const uint64_t *avg = s->averages[state];
        int n = snprintf(buf + used, size - used,
                         "%s avg10=%llu.%02llu avg60=%llu.%02llu avg300=%llu.%02llu total=%llu\n",
                         state == PSI_FULL ? "full" : "some",
                         (unsigned long long)(avg[0] / PSI_FIXED_ONE),
                         (unsigned long long)((avg[0] % PSI_FIXED_ONE) * 100 / PSI_FIXED_ONE),
                         (unsigned long long)(avg[1] / PSI_FIXED_ONE),
                         (unsigned long long)((avg[1] % PSI_FIXED_ONE) * 100 / PSI_FIXED_ONE),
                         (unsigned long long)(avg[2] / PSI_FIXED_ONE),
                         (unsigned long long)((avg[2] % PSI_FIXED_ONE) * 100 / PSI_FIXED_ONE),
                         (unsigned long long)(s->total[state] / 1000));
        if (n < 0 || (size_t)n >= size - used)
            return -EOVERFLOW;
        used += n;
    }
    return used;
}
static inline int psi_full_state(unsigned expected, unsigned covered, unsigned nonidle,
                                 unsigned stalled) {
    return expected && expected == covered && nonidle && nonidle == stalled;
}
struct psi_trigger {
    unsigned group, serial, full;
    uint64_t threshold, window, start_time, start_value, previous_growth;
    uint64_t last_sample, last_event;
    _Atomic unsigned pending;
    unsigned threshold_pending;
};
static inline int psi_parse_trigger(const char *text, int privileged, int *full,
                                    uint64_t *threshold, uint64_t *window) {
    char kind[5], extra;
    unsigned long long t, w;
    if (sscanf(text, "%4s %llu %llu %c", kind, &t, &w, &extra) != 3)
        return -EINVAL;
    if (!strcmp(kind, "some"))
        *full = 0;
    else if (!strcmp(kind, "full"))
        *full = 1;
    else
        return -EINVAL;
    if (!t || !w || t > w || w > 10000000 || (!privileged && w % 2000000))
        return -EINVAL;
    *threshold = t * 1000;
    *window = w * 1000;
    return 0;
}
static inline void psi_trigger_init(struct psi_trigger *t, unsigned group, unsigned serial,
                                    int full, uint64_t threshold, uint64_t window,
                                    uint64_t now, uint64_t total) {
    *t = (struct psi_trigger){.group = group, .serial = serial, .full = full,
                              .threshold = threshold, .window = window,
                              .start_time = now, .start_value = total, .last_sample = total};
}
static inline uint64_t psi_window_update(struct psi_trigger *t, uint64_t now, uint64_t total) {
    if (total < t->start_value || now < t->start_time) {
        t->start_time = now;
        t->start_value = total;
        t->previous_growth = 0;
        return 0;
    }
    uint64_t elapsed = now - t->start_time;
    uint64_t growth = total - t->start_value;
    if (elapsed > t->window) {
        t->start_time = now;
        t->start_value = total;
        t->previous_growth = growth;
    } else
        growth += t->previous_growth * (t->window - elapsed) / t->window;
    return growth;
}
static inline int psi_trigger_update(struct psi_trigger *t, uint64_t now, uint64_t total) {
    int fresh = total != t->last_sample;
    t->last_sample = total;
    if (!fresh && !t->threshold_pending)
        return 0;
    if (fresh && psi_window_update(t, now, total) >= t->threshold)
        t->threshold_pending = 1;
    if (!t->threshold_pending || now < t->last_event + t->window)
        return 0;
    atomic_store(&t->pending, 1);
    t->last_event = now;
    t->threshold_pending = 0;
    return 1;
}
static inline int mc_fd_number(const char **text, unsigned *fd) {
    const char *s = *text;
    if (*s < '0' || *s > '9')
        return -EINVAL;
    unsigned n = 0;
    do {
        unsigned d = *s++ - '0';
        if (n > (INT_MAX - d) / 10)
            return -EINVAL;
        n = n * 10 + d;
    } while (*s >= '0' && *s <= '9');
    *fd = n;
    *text = s;
    return 0;
}
static inline int mc_parse_mode(char *text, unsigned *event, unsigned *control,
                                unsigned *level, unsigned *mode) {
    const char *s = text;
    *mode = MC_NO_PASSTHROUGH;
    if (mc_fd_number(&s, event) || *s++ != ' ' || mc_fd_number(&s, control))
        return -EINVAL;
    if (*s && *s != ' ' && *s != '\n')
        return -EINVAL;
    s += strspn(s, " ");
    size_t n = strlen(s);
    if (n && s[n - 1] == '\n')
        text[s - text + --n] = 0;
    if (!n) {
        *level = MC_OOM_EVENT;
        return 0;
    }
    static const char *const levels[] = {"", "low", "medium", "critical"};
    for (unsigned i = MC_LOW; i <= MC_CRITICAL; ++i) {
        size_t len = strlen(levels[i]);
        if (strncmp(s, levels[i], len))
            continue;
        if (!s[len])
            *mode = MC_NO_PASSTHROUGH;
        else if (!strcmp(s + len, ",local"))
            *mode = MC_LOCAL;
        else if (!strcmp(s + len, ",hierarchy"))
            *mode = MC_HIERARCHY;
        else
            continue;
        *level = i;
        return 0;
    }
    return -EINVAL;
}
static inline int mc_parse(char *text, unsigned *event, unsigned *control, unsigned *level) {
    unsigned mode;
    return mc_parse_mode(text, event, control, level, &mode);
}
static inline int mc_trigger(unsigned old, unsigned now, unsigned threshold) {
    return threshold == MC_OOM_EVENT ? now == MC_OOM_EVENT && old != now :
           old < threshold && now >= threshold;
}
static inline int mc_deliver(unsigned mode, int ancestor, int signalled) {
    return !(ancestor && mode == MC_LOCAL) && !(signalled && mode == MC_NO_PASSTHROUGH);
}
int guest_pressure_start(unsigned process);
int guest_psi_read(unsigned group, unsigned serial, char *text, size_t size);
int guest_pressure_capable(void);
int guest_psi_tree_lock(unsigned owner);
void guest_psi_tree_unlock(void);
void guest_pressure_sample(int active, unsigned process);
