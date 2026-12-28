// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// PA_USER0 17..31 are available before the scheduler profiles. Keep this
// bounded even on a larger board; the resource never leaves the launcher.
enum { CG_CPU_COUNT = 16, CG_CPU_MASKS = 16, CG_CPU_BASE = 16 };
static inline unsigned cg_profile_mask(unsigned n, unsigned slot) {
    if (!n || n > CG_CPU_COUNT || !slot || slot >= CG_CPU_MASKS)
        return 0;
    if (n <= 4)
        return slot < (1u << n) ? slot : 0;
    // ROM init.sched.cfg uses 0-3, 0-4, 0-6, 0-7 and 2-3.
    unsigned all = (1u << n) - 1;
    if (slot == 1)
        return all;
    if (slot <= 7) {
        static const unsigned groups[] = {15, 31, 127, 255, 12, 3};
        unsigned mask = groups[slot - 2];
        return mask < all ? mask : 0;
    }
    return slot - 8 < n ? 1u << (slot - 8) : 0;
}
