// SPDX-License-Identifier: GPL-2.0-only
// Reserve independent DMA slices until their own completion, even when the
// device returns descriptors out of order. Queue indices wrap at 16 bits.
#pragma once
#include <stdint.h>
enum { VG_TX_SLOTS = 4, VG_TX_FULL = (1u << VG_TX_SLOTS) - 1 };
struct vg_tx {
    uint16_t consumed;
    unsigned pending;
};
static inline int vg_tx_release(struct vg_tx *tx, unsigned id) {
    if (id >= VG_TX_SLOTS || !(tx->pending & (1u << id)))
        return -1;
    tx->pending &= ~(1u << id);
    ++tx->consumed;
    return 0;
}
static inline unsigned vg_tx_next(const struct vg_tx *tx) {
    unsigned available = ~tx->pending & VG_TX_FULL;
    return available ? (unsigned)__builtin_ctz(available) : VG_TX_SLOTS;
}
