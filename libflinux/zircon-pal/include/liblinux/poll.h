// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <zircon/types.h>

struct fl_pollfd {
    int fd;
    uint16_t events, revents;
};
_Static_assert(sizeof(struct fl_pollfd) == 8, "Linux pollfd");

struct fl_poll_source {
    zx_handle_t handle;
    zx_signals_t read, write, hangup, error, priority, read_hangup;
    struct fl_socket_watch *socket;
    // Internal to fl_poll_wait, zero on entry.
    struct fl_poll_source *next;
    unsigned interest;
};
// Linux poll and epoll use the same readiness bit values. Keep the
// platform signal mapping and liblinux wait subscription in one place.
enum {
    FL_POLL_READ = 1 | 64, FL_POLL_WRITE = 4 | 256, FL_POLL_PRI = 2,
    FL_POLL_ERR = 8, FL_POLL_HUP = 16, FL_POLL_NVAL = 32, FL_POLL_RDHUP = 8192,
};
static inline zx_signals_t fl_poll_signals(const struct fl_poll_source *s, unsigned events) {
    return s->hangup | s->error | (events & FL_POLL_RDHUP ? s->read_hangup : 0) |
           (events & FL_POLL_READ ? s->read : 0) |
           (events & FL_POLL_WRITE ? s->write : 0) | (events & FL_POLL_PRI ? s->priority : 0);
}
static inline unsigned fl_poll_ready(const struct fl_poll_source *s, unsigned events, zx_signals_t seen) {
    return (seen & s->read ? events & FL_POLL_READ : 0) |
           (seen & s->write ? events & FL_POLL_WRITE : 0) |
           (seen & s->priority ? events & FL_POLL_PRI : 0) |
           (seen & s->hangup ? FL_POLL_HUP : 0) |
           (seen & s->read_hangup ? events & FL_POLL_RDHUP : 0) |
           (seen & s->error ? FL_POLL_ERR : 0);
}
// These helpers are called under the same file gate for transient poll
// entries and persistent epoll registrations. The subscriber owns its event.
int fl_poll_subscribe(struct fl_poll_source *source, unsigned events);
unsigned fl_poll_sample(struct fl_poll_source *source);
void fl_poll_unsubscribe(struct fl_poll_source *source);
// Called with the file table gate held. Any returned handle is borrowed.
typedef int (*fl_poll_lookup)(struct fl_pollfd *, struct fl_poll_source *);
// The caller installs the guest task mask under its gate and owns wake.
long fl_poll_wait(struct fl_pollfd *user, unsigned count, zx_time_t deadline, zx_handle_t wake,
                  fl_poll_lookup lookup, void (*unlock)(void), void (*lock)(void));

// A native socket file driver supplies the same node stored in
// file->liblinux_private and a nonblocking f_op->poll(file, NULL) adapter.
// Attach and detach under the file gate, before releasing the final file ref.
struct fl_socket_watch;
typedef unsigned (*fl_socket_query)(void *file);
int fl_socket_watch_attach(struct fl_socket_watch **, void *node, void *file, fl_socket_query);
void fl_socket_watch_detach(struct fl_socket_watch **);
void liblinux_pal_sync_wakeup_trad(void *node, unsigned revents, unsigned flags);
void liblinux_pal_append_wakeup_trad(void *node, unsigned revents, unsigned flags);
