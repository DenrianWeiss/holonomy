// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>

#include <errno.h>
enum { FL_SUPPLY_COUNT = 4, FL_SUPPLY_PACKET = 1024 };
static const char *const fl_supply_paths[FL_SUPPLY_COUNT] = {
    "/sys/class/power_supply/Battery/uevent", "/sys/class/power_supply/AC/uevent",
    "/sys/class/power_supply/USB/uevent", "/sys/class/power_supply/Wireless/uevent"
};
// Linux 6.6 lib/kobject_uevent.c kobject_actions. Only action IDs cross
// the hub. Never accept a guest-provided environment or arbitrary devpath.
static const char *const fl_ue_actions[] = {
    "add", "remove", "change", "move", "online", "offline", "bind", "unbind"
};
enum { FL_UE_ACTIONS = sizeof fl_ue_actions / sizeof *fl_ue_actions, FL_UE_CHANGE = 2 };
static inline int fl_supply_action(const char *text, size_t n) {
    if (n && (text[n - 1] == '\n' || !text[n - 1]))
        --n;
    for (unsigned i = 0; i < FL_UE_ACTIONS; ++i)
        if (strlen(fl_ue_actions[i]) == n && !memcmp(text, fl_ue_actions[i], n))
            return (int)i;
    return -EINVAL;
}
static inline int fl_supply_writer(unsigned pid, unsigned uid, const char *domain) {
    return pid && ((!uid && (!strcmp(domain, "u:r:init:s0") || (pid == 1 && !*domain))) ||
                   (uid == 1004 && !strcmp(domain, "u:r:ueventd:s0")));
}

struct fl_supply_event {
    uint64_t sequence;
    unsigned size;
    int online, capacity, temp, voltage, current;
    char data[FL_SUPPLY_PACKET];
};
struct fl_supply_events {
    uint64_t serial;
    struct fl_supply_event source[FL_SUPPLY_COUNT];
};
void fl_power_events_sample(struct fl_supply_events *);
int fl_power_trigger(struct fl_supply_events *, unsigned, unsigned, struct fl_supply_event *);
