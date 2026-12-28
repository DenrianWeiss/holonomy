// SPDX-License-Identifier: GPL-2.0-only
static _Atomic(zx_handle_t) signal_clients[FL_PID_LIMIT];
#include <stdatomic.h>
static _Atomic(zx_handle_t) children[FL_PID_LIMIT];
// Only direct children can be waited on. Avoid walking the entire PID
// namespace on every wait(-1), process-group signal or diagnostic sample.
static _Atomic uint64_t child_bits[(FL_PID_LIMIT + 63) / 64];
// Protected by the guest gate. A process polling wait4(-1) before its
// first fork must not walk every word in the PID namespace.
static unsigned direct_children;
_Static_assert(FL_TID_LIMIT <= UINT16_MAX, "wait owner ID width");
static uint16_t child_owner[FL_PID_LIMIT];
static void add_child(int id, zx_handle_t process) {
    ++direct_children;
    child_owner[id] = fl_signal_reader();
    children[id] = process;
    atomic_fetch_or(&child_bits[id / 64], 1UL << (id % 64));
}
static int next_child(int first) {
    for (int i = first / 64; i < (FL_PID_LIMIT + 63) / 64; ++i) {
        uint64_t bits = child_bits[i];
        if (i == first / 64)
            bits &= ~0UL << (first % 64);
        if (bits)
            return i * 64 + __builtin_ctzl(bits);
    }
    return FL_PID_LIMIT;
}
