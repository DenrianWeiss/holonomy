// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "../ipc/input.h"
#include <string.h>

// QEMU's virtual HID devices share a button table. A button can reach a
// different queue than the corresponding axis (the BTN handler is selected
// independently of REL/ABS/MTT). Scope this quirk to QEMU's own virtual pair.
enum { VI_QEMU_LEFT = 0x110, VI_QEMU_TOUCH = 0x14a };
struct input_pair {
    unsigned pointer, touch;
    unsigned targets[VI_MAX];
    unsigned percent;
    int32_t remainder[2];
};
struct input_batch {
    struct vi_packet out[VI_MAX];
    unsigned count, next;
};
static inline int input_qemu(const struct vi_caps *c) {
    return c->id[0] == 6 && c->id[1] == 0x0627 &&
           !strncmp(c->name, "QEMU Virtio ", 12);
}
static inline void input_pair_init(struct input_pair *p, struct vi_board *board) {
    *p = (struct input_pair){.pointer = VI_MAX, .touch = VI_MAX, .percent = 100};
    for (unsigned i = 0; i < board->count; ++i) {
        struct vi_caps *c = &board->device[i];
        if (!input_qemu(c))
            continue;
        if (c->id[2] == 3 && (c->abs[6] & 0x60) == 0x60 &&
            (c->abs[5] & 0x80) && (c->abs[7] & 2)) {
            // The commercial HDF classifier matches the lowercase substring.
            if (!strstr(c->name, "touchscreen") &&
                strlen(c->name) + sizeof(" touchscreen") <= sizeof c->name)
                strcat(c->name, " touchscreen");
            c->properties |= 2; // INPUT_PROP_DIRECT
            p->touch = i;
        } else if ((c->id[2] == 2 && (c->rel[0] & 3) == 3) ||
                   (c->id[2] == 3 && (c->abs[0] & 3) == 3)) {
            if (!strstr(c->name, "Mouse") && strlen(c->name) + sizeof(" Mouse") <= sizeof c->name)
                strcat(c->name, " Mouse");
            p->pointer = i;
        }
    }
    if (p->pointer == VI_MAX || p->touch == VI_MAX)
        return;
    struct vi_caps *m = board->device + p->pointer, *t = board->device + p->touch;
    m->keys[VI_QEMU_TOUCH/8] &= ~(1u << (VI_QEMU_TOUCH%8));
    t->keys[VI_QEMU_LEFT/8] = 0;
    t->keys[0x150/8] &= ~3u; // BTN_GEAR_DOWN, BTN_GEAR_UP
}
// A dedicated virtual-device serial opts into scaling. Read the exact
// length, since VIRTIO_INPUT_CFG_ID_SERIAL is not NUL terminated.
static inline unsigned input_mouse_percent(const struct vi_caps *c, const char *serial, size_t n) {
    static const char prefix[] = "fl-mouse-pct-";
    size_t len = sizeof prefix - 1;
    if (!input_qemu(c) || c->id[2] != 2 || (c->rel[0] & 3) != 3 ||
        n <= len || n > len + 3 || memcmp(serial, prefix, len))
        return 100;
    unsigned value = 0;
    for (size_t i = len; i < n; ++i) {
        if (serial[i] < '0' || serial[i] > '9')
            return 100;
        value = 10 * value + serial[i] - '0';
    }
    return value && value <= 400 ? value : 100;
}

static inline int32_t input_motion(struct input_pair *p, unsigned axis, int32_t delta) {
    // Divide toward zero so opposite subpixel motions cancel symmetrically.
    int64_t numerator = (int64_t)delta * p->percent + p->remainder[axis];
    int64_t whole = numerator / 100;
    p->remainder[axis] = (int32_t)(numerator % 100);
    return whole > INT32_MAX ? INT32_MAX : whole < INT32_MIN ? INT32_MIN : (int32_t)whole;
}

static inline void input_route(struct input_pair *p, unsigned src, struct vi_code e,
                               struct input_batch *batch) {
    batch->next = batch->count = 0;
    if (src == p->pointer && e.type == 2 && e.code <= 1) {
        e.value = input_motion(p, e.code, e.value);
        if (!e.value)
            return; // Same as the Linux input core for zero EV_REL.
    }
    if (p->pointer == VI_MAX || p->touch == VI_MAX ||
        (src != p->pointer && src != p->touch)) {
        batch->out[batch->count++] = (struct vi_packet){src, e, 0};
        return;
    }
    if (!e.type && !e.code) {
        // Split a mixed frame at the real SYN_REPORT. Never synthesize an
        // empty touch frame when only a mouse button was received.
        for (unsigned i = 0; i < VI_MAX; ++i)
            if (p->targets[src] & (1u << i))
                batch->out[batch->count++] = (struct vi_packet){i, e, 0};
        p->targets[src] = 0;
        return;
    }
    unsigned dst = src;
    if (e.type == 1 && e.code == VI_QEMU_TOUCH)
        dst = p->touch;
    if ((e.type == 1 && e.code >= VI_QEMU_LEFT && e.code < VI_QEMU_LEFT + 8) ||
        (e.type == 2 && e.code == 8))
        dst = p->pointer;
    p->targets[src] |= 1u << dst;
    batch->out[batch->count++] = (struct vi_packet){dst, e, 0};
}
