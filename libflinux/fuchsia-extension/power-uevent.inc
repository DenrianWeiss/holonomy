// SPDX-License-Identifier: GPL-2.0-only
#include "power-uevent.h"
// Called under the hub's ue_gate. Format the same attributes as sysfs.
// Explicit synthetic events do not consume or overwrite the polling baseline.
static int fl_supply_format(struct fl_supply_events *state, unsigned i, unsigned action,
                            int synth, const struct fl_meter *m, struct fl_supply_event *e) {
    static const char *const names[FL_SUPPLY_COUNT] = {"Battery", "AC", "USB", "Wireless"};
    const char *name = names[i], *act = fl_ue_actions[action];
    char fields[4096];
    long n = fl_power_supply(fl_supply_paths[i], "uevent", m, fields);
    int head = snprintf(e->data, sizeof e->data,
        "%s@/devices/virtual/power_supply/%s%cACTION=%s%c"
        "DEVPATH=/devices/virtual/power_supply/%s%cSUBSYSTEM=power_supply%c"
        "SEQNUM=%llu%c", act, name, 0, act, 0, name, 0, 0, (unsigned long long)(state->serial + 1), 0);
    static const char marker[] = "SYNTH_UUID=0";
    if (head <= 0 || n <= 0 || n >= (long)sizeof fields ||
        (size_t)(head + n) + (synth ? sizeof marker : 0) > sizeof e->data)
        return -EOVERFLOW;
    if (synth) {
        memcpy(e->data + head, marker, sizeof marker);
        head += sizeof marker;
    }
    for (long j = 0; j < n; ++j)
        e->data[head + j] = fields[j] == '\n' ? 0 : fields[j];
    e->size = head + n;
    e->online = m->online;
    e->capacity = m->percent;
    e->temp = m->temp;
    e->voltage = i ? m->vbus : m->mv;
    e->current = i ? m->ibus : m->ma;
    e->sequence = ++state->serial;
    return 0;
}
int fl_power_trigger(struct fl_supply_events *state, unsigned i, unsigned action,
                     struct fl_supply_event *event) {
    if (i >= FL_SUPPLY_COUNT || action >= FL_UE_ACTIONS)
        return -EINVAL;
    if (!tasks || fl_board_power_attr)
        return -ENODEV;
    struct fl_meter m = fl_power_sample(&tasks->power, -1);
    return fl_supply_format(state, i, action, 1, &m, event);
}
void fl_power_events_sample(struct fl_supply_events *state) {
    if (!tasks || fl_board_power_attr)
        return;
    struct fl_meter m = fl_power_sample(&tasks->power, -1);
    // Only Battery and AC vary in the virtual model. USB and Wireless have
    // constant offline attributes and only emit on explicit sysfs requests.
    for (unsigned i = 0; i < 2; ++i) {
        struct fl_supply_event *e = &state->source[i];
        int voltage = i ? m.vbus : m.mv, current = i ? m.ibus : m.ma;
        if (e->size && e->online == m.online && e->voltage == voltage &&
            e->current == current && (i || (e->capacity == m.percent && e->temp == m.temp)))
            continue;
        fl_supply_format(state, i, FL_UE_CHANGE, 0, &m, e);
    }
}
