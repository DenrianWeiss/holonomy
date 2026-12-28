// One Zircon port per supervisor interested in child exits. The notification
// does not take ownership of the wait status or close the process handle.
#include <zircon/syscalls/port.h>
static zx_handle_t child_port;
static int child_events(void *unused) {
    (void)unused;
    zx_port_packet_t packet;
    while (!zx_port_wait(child_port, ZX_TIME_INFINITE, &packet)) {
        unsigned child = packet.key;
        if (child < 2 || child >= FL_PID_LIMIT || packet.status ||
            !(packet.signal.observed & ZX_PROCESS_TERMINATED))
            continue;
        GATE_LOCK();
        zx_info_process_t info;
        if (!children[child] || fl_session_generation(child) != packet.key >> 32 ||
            zx_object_get_info(children[child], ZX_INFO_PROCESS, &info, sizeof info, NULL, NULL)) {
            GATE_UNLOCK();
            continue;
        }
        const unsigned index = 16; // SIGCHLD
        const uint64_t bit = 1UL << index;
        int queued = dispositions[index].handler > 1;
        for (unsigned t = 1; t < FL_THREAD_SLOTS; ++t)
            if (signals[t].live && ((signals[t].waiting | signals[t].mask) & bit))
                queued = 1;
        if (queued && !(shared_signals.pending & bit) && dispositions[index].handler != 1) {
            shared_signals.sender[index] = child;
            shared_signals.uid[index] = task_real_uid(child);
            int status = child_wait_status(info.return_code);
            shared_signals.code[index] = (status & 127) ? 2 : 1;
            shared_signals.status = (status & 127) ? status & 127 : status >> 8;
            shared_signals.pending |= bit;
            fl_signalfd_refresh();
            for (unsigned t = 1; t < FL_THREAD_SLOTS; ++t)
                if ((signals[t].waiting & bit) ||
                    (signals[t].interruptible && !(signals[t].mask & bit))) {
                    atomic_fetch_add(&signals[t].sequence, 1);
                    zx_futex_wake(&signals[t].sequence, 1);
                }
        }
        GATE_UNLOCK();
    }
    return 0;
}
static uint64_t child_key(int child, unsigned generation) {
    return ((uint64_t)generation << 32) | (unsigned)child;
}
static void forget_child(int child, unsigned generation) {
    if (child_port)
        zx_port_cancel(child_port, children[child], child_key(child, generation));
    if ((shared_signals.pending & (1UL << 16)) && shared_signals.sender[16] == child &&
        shared_signals.code[16] > 0) {
        shared_signals.pending &= ~(1UL << 16);
        fl_signalfd_refresh();
    }
}
static void watch_child(int child) {
    uint64_t key = child_key(child, fl_session_generation(child));
    if (child_port && zx_object_wait_async(atomic_load(&children[child]), child_port, key,
                                           ZX_PROCESS_TERMINATED, 0))
        LOG("FL_SIGNALFD watch failed child=%d\n", child);
}
int fl_signal_watch_children(void) {
    if (child_port)
        return 0;
    if (zx_port_create(0, &child_port))
        return -12;
    thrd_t thread;
    if (thrd_create(&thread, child_events, NULL) != thrd_success) {
        zx_handle_close(child_port);
        child_port = 0;
        return -12;
    }
    thrd_detach(thread);
    for (int i = next_child(2); i < FL_PID_LIMIT; i = next_child(i + 1))
        if (atomic_load(&children[i]))
            watch_child(i);
    return 0;
}
