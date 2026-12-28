// SPDX-License-Identifier: GPL-2.0-only
#pragma once

enum { FL_PRESENT_PENDING, FL_PRESENT_COPYING, FL_PRESENT_DONE };

// Keep the point in the shared open description. The VMO's identity
// survives dup, fork and Binder import, including fd-number reuse.
int fl_fence_present_create(uint64_t *point) {
    int fd = fl_fence_eventfd_create(0, point);
    if (fd < 0)
        return fd;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(handles[fd].event_vmo, ZX_INFO_HANDLE_BASIC,
                           &info, sizeof info, NULL, NULL) || !info.koid) {
        close_fd(fd);
        return -EIO;
    }
    handles[fd].event_state->present_point = info.koid;
    atomic_init(&handles[fd].event_state->present_state, FL_PRESENT_PENDING);
    *point = info.koid;
    return fd;
}

static struct event_state *present_fence_state(int fd) {
    return by_fd(fd) == &event_node ? handles[description(fd)].event_state : NULL;
}

int fl_fence_present_begin(uint64_t point) {
    if (!point)
        return -EINVAL;
    for (int fd = 0; fd < MAXFD; ++fd) {
        struct event_state *state = present_fence_state(fd);
        if (state && state->present_point == point) {
            unsigned pending = FL_PRESENT_PENDING;
            if (atomic_compare_exchange_strong(&state->present_state, &pending, FL_PRESENT_COPYING))
                return fd;
            return pending == FL_PRESENT_COPYING ? -EBUSY : -EINVAL;
        }
    }
    return -ENOENT;
}

static void present_fence_signal(int fd, struct event_state *state) {
    atomic_store(&state->count, 1);
    publish_event_state(fd);
    atomic_store(&state->present_state, FL_PRESENT_DONE);
}

// Begin, pixel copy and end run under the same guest FD gate.
void fl_fence_present_end(int fd, int copied) {
    struct event_state *state = present_fence_state(fd);
    if (copied)
        present_fence_signal(fd, state);
    else
        atomic_store(&state->present_state, FL_PRESENT_PENDING);
}

int fl_fence_present_cancel(int fd) {
    struct event_state *state = present_fence_state(fd);
    if (!state)
        return -EBADF;
    if (!state->present_point)
        return -EINVAL;
    unsigned pending = FL_PRESENT_PENDING;
    if (!atomic_compare_exchange_strong(&state->present_state, &pending, FL_PRESENT_COPYING))
        return pending == FL_PRESENT_DONE ? 0 : -EBUSY;
    present_fence_signal(fd, state);
    return 0;
}
