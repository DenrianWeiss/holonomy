// SPDX-License-Identifier: GPL-2.0-only
// Huawei Linux 6.6 evdev_pass_values, __pass_event, evdev_read and
// evdev_set_clk_type. head is private until SYN_REPORT commits a frame.
struct vi_stream {
    unsigned head, tail, ready;
    int clock;
    struct vi_event ring[VI_QUEUE];
};
static struct vi_event vi_stamp(struct vi_code code, int64_t ns) {
    return (struct vi_event){ns / 1000000000, (ns % 1000000000) / 1000, code};
}
static void vi_push(struct vi_stream *s, struct vi_code code, int64_t ns) {
    if (!code.type && !code.code && s->head == s->ready)
        return; // A frame consisting solely of filtered events is invisible.
    unsigned mask = VI_QUEUE - 1;
    if (((s->head + 1) & mask) == s->tail) {
        s->ready = s->tail = s->head;
        s->ring[s->head] = vi_stamp((struct vi_code){0, 3, 0}, ns);
        s->head = (s->head + 1) & mask;
    }
    s->ring[s->head] = vi_stamp(code, ns);
    s->head = (s->head + 1) & mask;
    if (code.type == 0 && code.code == 0)
        s->ready = s->head;
}
static int vi_pop(struct vi_stream *s, struct vi_event *out, unsigned n) {
    if (n > VI_BATCH || !n)
        return -EINVAL;
    unsigned done = 0;
    while (s->tail != s->ready && done < n) {
        out[done++] = s->ring[s->tail];
        s->tail = (s->tail + 1) & (VI_QUEUE - 1);
    }
    return done ? (int)done : -EAGAIN;
}
static int vi_change_clock(struct vi_stream *s, unsigned clk, int64_t ns) {
    if (clk != 0 && clk != 1 && clk != 7)
        return -EINVAL;
    if (s->clock != (int)clk && s->head != s->tail) {
        s->tail = s->ready = s->head;
        vi_push(s, (struct vi_code){0, 3, 0}, ns);
    }
    s->clock = clk;
    return 0;
}
static int vi_update(struct vi_caps *d, struct vi_code e) {
    unsigned i = e.code >> 3, bit = 1u << (e.code & 7);
    switch (e.type) {
    case 0: return !e.code;
    case 1:
        if (i >= sizeof d->keys || !(d->keys[i] & bit) || (unsigned)e.value > 2)
            return 0;
        if (e.value)
            d->pressed[i] |= bit;
        else
            d->pressed[i] &= ~bit;
        return 1;
    case 2: return i < sizeof d->rel && (d->rel[i] & bit);
    case 3:
        if (i >= sizeof d->abs || !(d->abs[i] & bit))
            return 0;
        if (e.code == 0x2f) {
            if (e.value < d->axes[e.code].min || e.value > d->axes[e.code].max)
                return 0;
        } else if (e.code >= 0x30 && e.code <= 0x3f) {
            if (!(d->abs[0x2f / 8] & (1u << (0x2f % 8))) ||
                (e.code == 0x39 && e.value < -1))
                return 0;
            int slot = d->axes[0x2f].value;
            if (slot < 0 || slot > d->axes[0x2f].max || slot >= VI_MT_SLOTS)
                return 0;
            d->slots[slot][e.code - 0x30] = e.value;
        }
        d->axes[e.code].value = e.value;
        return 1;
    default: return 0;
    }
}
