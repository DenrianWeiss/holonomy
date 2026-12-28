// SPDX-License-Identifier: GPL-2.0-only
// All list, signal and mask transitions happen with the guest gate held.
// While blocked, a task owns either a private event (poll/select) or a
// wake packet on an existing epoll port. Key zero is reserved for wakeups.
struct poll_waiter {
    struct poll_waiter *next;
    struct signal_state *task;
    zx_handle_t wake, port;
    uint64_t saved;
    int notified, requeue;
};
static struct poll_waiter *poll_waiters;
static _Thread_local struct poll_waiter poll_self;
static _Thread_local int poll_restore;
static _Thread_local uint64_t poll_temporary;

// Linux get_signal / Starnix dequeue_signal select one recipient under the
// signal lock. A process-directed signal must not interrupt every poller
// that happens to return to its runner before the first handler is built.
// Save siginfo and the selected action while the temporary mask is live.
static _Thread_local struct {
    struct guest_action action;
    int info[32];
} poll_claim;

static void poll_claim_interrupt(struct signal_state *s) {
    for (int shared = 0; shared <= 1; ++shared) {
        uint64_t pending = (shared ? shared_signals.pending : s->queued) & ~s->mask;
        while (pending) {
            unsigned i = __builtin_ctzl(pending);
            pending &= pending - 1;
            if (default_termination(i + 1))
                return;
            if (dispositions[i].handler <= 1)
                continue;
            poll_claim.action = dispositions[i];
            signal_info(s, shared, i, poll_claim.info);
            if (poll_claim.action.flags & 0x80000000u)
                dispositions[i].handler = 0;
            consume_signal(s, shared, i);
#ifdef FL_CORE_IMAGES
            if (!strcmp(guest_domain(), "u:r:file_guard_server:s0")) {
                static unsigned reports;
                unsigned n = ++reports;
                if (!(n & (n - 1)))
                    LOG("FL_POLL_SIGNAL pid=%d tid=%u sig=%u shared=%d code=%d n=%u\n",
                        pid, fl_signal_reader(), i + 1, shared, poll_claim.info[2], n);
            }
#endif
            return;
        }
    }
}

static int poll_caught(struct signal_state *s) {
    uint64_t pending = (s->queued | shared_signals.pending) & ~s->mask;
    while (pending) {
        unsigned i = __builtin_ctzl(pending);
        if (dispositions[i].handler > 1 || default_termination(i + 1))
            return 1;
        pending &= pending - 1;
    }
    return 0;
}

static void poll_notify(struct poll_waiter *w) {
    int pending = poll_caught(w->task);
    if (w->port) {
        if (pending && !w->notified) {
            zx_port_packet_t pkt = {0};
            if (!zx_port_queue(w->port, &pkt))
                w->notified = 1;
        }
    } else if (pending != w->notified) {
        if (!zx_object_signal(w->wake, pending ? 0 : ZX_USER_SIGNAL_0, pending ? ZX_USER_SIGNAL_0 : 0))
            w->notified = pending;
    }
}

void fl_poll_refresh(void) {
    poll_self.requeue = 0;
    for (struct poll_waiter *w = poll_waiters; w; w = w->next)
        poll_notify(w);
}

int fl_poll_interrupted(void) {
    return poll_self.task && poll_caught(poll_self.task);
}

// Drain queued readiness before requeueing a peer's signal. Requeueing
// inline can keep a zero-time or interrupted wait spinning under the gate.
void fl_poll_wake_consumed(zx_handle_t port) {
    for (struct poll_waiter *w = poll_waiters; w; w = w->next)
        if (w->port == port && w->notified) {
            w->notified = 0;
            if (w != &poll_self)
                poll_self.requeue = 1;
        }
}

int fl_poll_begin(uintptr_t ptr, size_t size, zx_handle_t port, zx_handle_t *event) {
    struct signal_state *s = &signals[fl_thread_slot(fl_signal_reader(), pid)];
    uint64_t mask = s->mask;
    if (ptr) {
        if (size != sizeof mask)
            return -22;
        if (__arch_copy_from_user(&mask, (void *)ptr, sizeof mask))
            return -14;
        mask &= ~((1ULL << 8) | (1ULL << 18));
    }
    zx_handle_t wake = 0;
    if (!port && zx_event_create(0, &wake))
        return -12;
    if (event)
        *event = wake;
    poll_self = (struct poll_waiter){poll_waiters, s, wake, port, s->mask, 0, 0};
    poll_waiters = &poll_self;
    s->mask = mask;
    s->interruptible = 1;
    poll_notify(&poll_self);
    return 0;
}

long fl_poll_end(long result) {
    struct poll_waiter **slot = &poll_waiters;
    while (*slot != &poll_self)
        slot = &(*slot)->next;
    *slot = poll_self.next;
    if (poll_self.requeue)
        fl_poll_refresh();
    struct signal_state *s = poll_self.task;
    // A caught signal runs under the temporary mask. Its signal frame must
    // restore the mask from before the syscall, even if it was blocked then.
    if (result == -4 && poll_caught(s)) {
        poll_claim_interrupt(s);
        poll_temporary = s->mask;
        poll_restore = 1;
    }
    s->mask = poll_self.saved;
    s->interruptible = 0;
    if (poll_self.wake)
        zx_handle_close(poll_self.wake);
    poll_self = (struct poll_waiter){0};
    return result;
}
