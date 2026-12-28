// SPDX-License-Identifier: GPL-2.0-only
// Guest futex(2) dispatch, separated from threads.inc for host unit testing.
// Included after threads.inc in init.c. Private and non-shareable keys use the
// runner queue in zircon-pal/futex.c. Non-private MAP_SHARED keys use the hub
// broker; PI stays in atomic_futex_call from futex-pi.inc.
#include "guest.h"
static long atomic_futex_call(unsigned, const uint64_t *, zx_time_t);
// futex_call runs outside the guest gate. A concurrent mmap, mremap or
// munmap may move the VMA array or release its last reference. Resolve
// both keys in one snapshot; never wait or enter the broker under the gate.
static int resolve_futex_keys(uintptr_t addr, struct guest_futex_word *first,
                              uintptr_t next, struct guest_futex_word *second) {
    GATE_LOCK();
    int a = guest_shared_futex_word(addr, first);
    int b = a < 0 || !second ? a : guest_shared_futex_word(next, second);
    GATE_UNLOCK();
    if (a == b)
        return a;
    if (a == 1)
        zx_handle_close(first->vmo);
    if (b == 1)
        zx_handle_close(second->vmo);
    return b < 0 ? b : -95; // Cannot move waiters across different queues.
}
static long futex_call(uint64_t *x) {
    uint64_t args[6];
    if (x[0] >> 56) {
        memcpy(args, x, sizeof args);
        args[0] &= 0x00ffffffffffffffUL;
        x = args;
    }
    if (!x[0])
        return -14;
    if (x[0] & 3)
        return -22;
    unsigned op = (unsigned)x[1] & ~(128u | 256u); // FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME
    if ((x[1] & 256) && op != 9 && op != 11 && op != 13)
        return -38;
    if (op == 3 || op == 4) {
        int expected = (int)x[5];
        uintptr_t destination = x[4] & 0x00ffffffffffffffUL;
        if (x[1] & 128)
            return zircon_guest_requeue(x[0], (uint32_t)x[2], destination, (uint32_t)x[3],
                                        op == 4 ? &expected : NULL);
        struct guest_futex_word source_word, destination_word;
        int source = resolve_futex_keys(x[0], &source_word, destination, &destination_word);
        if (source < 0)
            return source;
        if (!source)
            return zircon_guest_requeue(x[0], (uint32_t)x[2], destination, (uint32_t)x[3],
                                        op == 4 ? &expected : NULL);
        return guest_shared_futex_requeue(source_word, (uint32_t)x[2], destination_word,
                                          (uint32_t)x[3], op == 4 ? &expected : NULL);
    }
    if (op == 1 || op == 10) {
        uint32_t mask = op == 1 ? UINT32_MAX : (uint32_t)x[5];
        if (x[1] & 128)
            return zircon_guest_wake_local(x[0], (uint32_t)x[2], mask);
        struct guest_futex_word word;
        int shared = resolve_futex_keys(x[0], &word, 0, NULL);
        if (shared < 0)
            return shared;
        return shared ? guest_shared_futex_wake(word, (uint32_t)x[2], mask) :
                        zircon_guest_wake_local(x[0], (uint32_t)x[2], mask);
    }
    if (op == 5 && !(x[1] & 128)) {
        uintptr_t second = x[4] & 0x00ffffffffffffffUL;
        struct guest_futex_word first_word, second_word;
        int first = resolve_futex_keys(x[0], &first_word, second, &second_word);
        if (first < 0)
            return first;
        if (first) {
            uint32_t probe;
            if (__arch_copy_from_user(&probe, (const void *)second, sizeof probe)) {
                zx_handle_close(first_word.vmo);
                zx_handle_close(second_word.vmo);
                return -14;
            }
            return guest_shared_futex_wake_op(first_word, (uint32_t)x[2], second_word,
                                              (uint32_t)x[3], (uint32_t)x[5]);
        }
    }
    if (op == 5 || op == 7 || op == 8)
        return atomic_futex_call(op, x, ZX_TIME_INFINITE);
    if (op != 0 && op != 9 && op != 6 && op != 13)
        return -38;
    int64_t deadline = ZX_TIME_INFINITE;
    if (x[3]) {
        struct fl_timespec t;
        if (__arch_copy_from_user(&t, (void *)x[3], sizeof t))
            return -14;
        if (t.sec < 0 || t.nsec < 0 || t.nsec >= 1000000000)
            return -22;
        deadline = t.sec > (INT64_MAX - t.nsec) / 1000000000 ?
                   ZX_TIME_INFINITE : t.sec * 1000000000 + t.nsec;
        if (op == 0)
            deadline = zx_deadline_after(deadline);
        else if ((x[1] & 256) || op == 6) {
            int64_t real, mono;
            if (fl_realtime_sample(&real, &mono))
                return -5;
            int64_t delta = real - mono;
            deadline = delta < 0 && deadline > INT64_MAX + delta ? ZX_TIME_INFINITE : deadline - delta;
        }
    }
    if (op == 6 || op == 13)
        return atomic_futex_call(op, x, deadline);
    if (!(x[1] & 128)) {
        struct guest_futex_word word;
        int shared = resolve_futex_keys(x[0], &word, 0, NULL);
        if (shared < 0)
            return shared;
        if (shared)
            return guest_shared_futex_wait(word, (int)x[2], op == 0 ? UINT32_MAX : (uint32_t)x[5],
                                           deadline, block_futex_boundary);
    }
    return zircon_guest_wait_observed(x[0], (int)x[2], op == 0 ? UINT32_MAX : (uint32_t)x[5],
                                      deadline, block_futex_boundary);
}
