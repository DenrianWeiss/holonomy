// SPDX-License-Identifier: GPL-2.0-only
// Wake selection and deadline helpers for binder_thread_read. Pure logic so
// host tests can exercise multi-queue readiness without Zircon handles.
static zx_handle_t binder_wake_source(int is_reply, zx_signals_t primary_pending,
                                      zx_signals_t secondary_pending,
                                      zx_handle_t secondary_handle, zx_handle_t primary) {
    if (is_reply)
        return primary;
    if (primary_pending & (ZX_SOCKET_READABLE | ZX_SOCKET_PEER_CLOSED))
        return primary;
    if (secondary_handle && (secondary_pending & ZX_SOCKET_READABLE))
        return secondary_handle;
    return 0;
}

// The active reader polls the process-wide death queue every 250ms.
// Deferred readers get a direct handoff or signal and retain a rescue
// poll. Stagger timers even after a stall expires all old deadlines.
static zx_time_t binder_receive_deadline(int is_reply, int deferred, zx_time_t now,
                                         uint32_t pid, uint32_t tid) {
    if (is_reply)
        return ZX_TIME_INFINITE;
    // Recheck both active and deferred queues within the same bound.
    zx_time_t period = 250000000;
    uint32_t key = pid * 2654435769u + tid * 2246822519u + (deferred ? 0x80000000u : 0);
    zx_time_t phase = ((uint64_t)key * period) >> 32;
    zx_time_t delta = phase - now % period;
    return now + (delta > 0 ? delta : period + delta);
}

static int binder_socket_ready(const zx_wait_item_t *items, unsigned count) {
    for (unsigned i = 0; i < count; ++i)
        if (items[i].pending & items[i].waitfor)
            return 1;
    return 0;
}

// A looper that entered read before BINDER_SET_CONTEXT_MGR must not stay
// pinned to the entry-time inbox handle after manager is published. Resolve
// both current endpoints on every pass and alternate preference so one
// socket cannot starve the other.
static void binder_incoming_queues(zx_handle_t manager_h, zx_handle_t inbox_h,
                                   zx_handle_t fallback_h, int prefer_inbox,
                                   zx_handle_t *primary_out, zx_handle_t *secondary_out) {
    zx_handle_t primary = 0, secondary = 0;
    if (manager_h && inbox_h) {
        primary = prefer_inbox ? inbox_h : manager_h;
        secondary = prefer_inbox ? manager_h : inbox_h;
    } else if (manager_h) {
        primary = manager_h;
    } else if (inbox_h) {
        primary = inbox_h;
    } else {
        primary = fallback_h;
    }
    *primary_out = primary;
    *secondary_out = secondary;
}

// Linux binder_select_thread_ilocked wakes one waiter for process work.
// Zircon sockets wake every reader, so only the first sleeping looper
// subscribes. Others keep their own interrupt event and periodic death
// check. A ready queue can always be drained immediately under the gate.
// Never put private synchronous replies (including callbacks) on this list.
struct binder_work_waiter {
    struct binder_work_waiter *prev, *next;
    zx_handle_t event;
};
static struct binder_work_waiter *work_head, *work_tail;

// All list access, including handoff, occurs with the guest gate held.
// A waiter lives until receive() returns and owns its event throughout.
static int binder_defer_work(struct binder_work_waiter *w, zx_handle_t event,
                             int is_reply, int is_looper, int is_manager) {
    if (is_reply || !is_looper || is_manager)
        return 0;
    if (!w->event) {
        w->event = event;
        w->prev = work_tail;
        if (work_tail)
            work_tail->next = w;
        else
            work_head = w;
        work_tail = w;
    }
    return w != work_head;
}

static zx_handle_t binder_leave_work(struct binder_work_waiter *w) {
    if (!w->event)
        return 0;
    int promote = w == work_head;
    if (w->prev)
        w->prev->next = w->next;
    else
        work_head = w->next;
    if (w->next)
        w->next->prev = w->prev;
    else
        work_tail = w->prev;
    *w = (struct binder_work_waiter){0};
    return promote && work_head ? work_head->event : 0;
}
