// SPDX-License-Identifier: GPL-2.0-only
// A single event per unbound epoch. Under endpoint_gate, either the endpoint
// is already live or this waiter pins the event which publication will set.
// Never sleep holding the registry lock, the guest gate, or a receiver thread.
static zx_handle_t context_event;
static _Atomic zx_time_t context_demand_until;
int hub_binder_boot_waiters(void) {
    zx_time_t until = atomic_load(&context_demand_until);
    return until && zx_clock_get_monotonic() < until;
}
static void context_published(void) {
    if (context_event) {
        zx_object_signal(context_event, 0, ZX_USER_SIGNAL_0);
        zx_handle_close(context_event);
        context_event = 0;
    }
    atomic_store(&context_demand_until, 0);
}
static int context_subscribe(zx_time_t deadline, zx_handle_t *wait) {
    for (unsigned i = 0; i < sizeof slots / sizeof *slots; ++i) {
        if (strcmp(slots[i].name, "binder.context"))
            continue;
        if (slots[i].type || !slots[i].sender)
            return -EIO;
        if (zx_object_wait_one(slots[i].sender, ZX_SOCKET_PEER_CLOSED, 0, NULL)
                == ZX_ERR_TIMED_OUT)
            return 1;
        break;
    }
    if (!context_event && zx_event_create(0, &context_event))
        return -ENOMEM;
    if (zx_handle_duplicate(context_event, ZX_RIGHT_WAIT | ZX_RIGHT_TRANSFER, wait))
        return -ENOMEM;
    if (deadline > atomic_load(&context_demand_until))
        atomic_store(&context_demand_until, deadline);
    return 0;
}
