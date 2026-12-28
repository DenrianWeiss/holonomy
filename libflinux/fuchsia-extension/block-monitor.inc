// SPDX-License-Identifier: GPL-2.0-only
#include "blockaware.h"

// Huawei ulwt_monitorfd_ctx has one watch per process. Keep a separate
// reference for epoll so closing any one guest alias cannot cancel a watch.
static zx_handle_t block_monitor_event;
static int block_monitor_signaled;

void guest_block_notify(void) {
    if (!block_monitor_event)
        return;
    struct fl_ba *state = guest_block_state();
    int ready = state && fl_ba_pending(state);
    // Called on every worker transition. Only cross into Zircon on a
    // change of readiness, including consumption and condition updates.
    if (ready != block_monitor_signaled &&
        !zx_object_signal(block_monitor_event, ready ? 0 : ZX_USER_SIGNAL_0,
                          ready ? ZX_USER_SIGNAL_0 : 0))
        block_monitor_signaled = ready;
}

static void block_monitor_release(void) {
    struct fl_ba *state = guest_block_state();
    if (state)
        fl_ba_unwatch(state);
    zx_handle_close(block_monitor_event);
    block_monitor_event = ZX_HANDLE_INVALID;
    block_monitor_signaled = 0;
}

int guest_block_monitor(int fd, uintptr_t cond_addr) {
    struct fl_ba *state = guest_block_state();
    if (!state || fd < -1)
        return -22;
    if (fd == -1 && block_monitor_event)
        return -16;
    if (fd >= 0 && by_fd(fd) != &block_node)
        return -9;
    struct fl_ba_cond cond;
    if (!cond_addr || __arch_copy_from_user(&cond, (void *)cond_addr, sizeof cond))
        return -14;
    if (fd >= 0) {
        int rc = fl_ba_watch(state, &cond);
        if (rc)
            return rc;
    } else {
        fd = fd_find(3, 0);
        if ((unsigned)fd >= guest_nofile_limit())
            return -24;
        zx_handle_t monitor, alias;
        if (zx_event_create(0, &monitor))
            return -12;
        if (zx_handle_duplicate(monitor, ZX_RIGHT_SAME_RIGHTS, &alias)) {
            zx_handle_close(monitor);
            return -24;
        }
        int rc = fl_ba_watch(state, &cond);
        if (rc) {
            zx_handle_close(alias);
            zx_handle_close(monitor);
            return rc;
        }
        block_monitor_event = monitor;
        block_monitor_refs = 1;
        fd_set_file(fd, &block_node);
        handles[fd].event = alias;
        handles[fd].cloexec = 1;
        handles[fd].flags = 0x800; // O_RDONLY | O_NONBLOCK
    }
    guest_block_notify();
    return fd;
}

// libffrt consumes one notification byte. Never drop a notification on
// EFAULT or signal a write-ready event as an eventfd counter would do.
static long block_monitor_read(int fd, long nr, uint64_t *x) {
    uintptr_t dst = x[1];
    if (nr == FL_readv) {
        struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
        int rc = import_io_vectors(&list, x[1], x[2]);
        if (rc || !list.bytes)
            return rc;
        for (size_t i = 0; i < x[2]; ++i) {
            if (list.v[i].len) {
                dst = list.v[i].ptr;
                break;
            }
        }
    } else if (!x[2]) {
        return 0;
    }
    for (;;) {
        struct fl_ba *state = guest_block_state();
        if (!state)
            return -9;
        if (fl_ba_pending(state)) {
            const unsigned char value = 1;
            if (copyout(dst, &value, sizeof value) < 0)
                return -14;
            int rc = fl_ba_consume(state);
            guest_block_notify();
            return rc ? rc : 1;
        }
        int rc = wait_event_counter(fd, 0, 0);
        if (rc)
            return rc;
    }
}
