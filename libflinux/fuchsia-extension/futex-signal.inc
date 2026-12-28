// SPDX-License-Identifier: GPL-2.0-only
// Borrow the actual sleep target until disarm. Registration and signal
// delivery share the guest gate, never the PAL queue lock or broker lock.
static struct futex_sleep {
    zx_futex_t *word;
    zx_handle_t event;
} futex_sleepers[FL_THREAD_SLOTS];

static void interrupt_futex(unsigned slot) {
    struct futex_sleep w = futex_sleepers[slot];
    if (!w.word && !w.event)
        return;
    struct signal_state *s = &signals[slot];
    uint64_t pending = (s->queued | shared_signals.pending) & ~s->mask;
    while (pending) {
        unsigned index = __builtin_ctzll(pending);
        if (dispositions[index].handler > 1) {
            if (w.word) {
                int32_t expected = 0;
                // A real wake owns state 1 and cannot be overwritten.
                if (atomic_compare_exchange_strong(w.word, &expected, -1))
                    zx_futex_wake(w.word, 1);
            } else {
                zx_object_signal(w.event, 0, ZX_USER_SIGNAL_1);
            }
            break;
        }
        pending &= pending - 1;
    }
}

void fl_futex_signal_watch(zx_futex_t *word, zx_handle_t event) {
    GATE_LOCK();
    unsigned slot = fl_thread_slot(reader_tid ? reader_tid : (unsigned)pid, pid);
    futex_sleepers[slot] = (struct futex_sleep){word, event};
    // Catch delivery between the SVC boundary and queue registration.
    if (word || event)
        interrupt_futex(slot);
    GATE_UNLOCK();
}
