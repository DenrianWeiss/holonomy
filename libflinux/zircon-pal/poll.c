// SPDX-License-Identifier: GPL-2.0-only
#include "fl_abi.h"
#include <liblinux/poll.h>
#include <liblinux/fl_port.h>
#include <stdlib.h>
#include <pthread.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/port.h>

// Only compare opaque node addresses. A wake can arrive with the Linux
// socket callback lock held, so never take the guest gate or call Linux here.
#define RECHECK (0x20000u | 0x0800u)
struct fl_socket_watch {
    void *node, *file;
    fl_socket_query query;
    struct fl_poll_source *waiters;
    unsigned ready, refs;
    unsigned long revision;
    struct fl_socket_watch *next;
};
static pthread_mutex_t watches_lock = PTHREAD_MUTEX_INITIALIZER;
static struct fl_socket_watch *watches;

// One event per waiter keeps independent Linux masks exact, including
// POLLIN vs POLLRDNORM and unrequested POLLERR/POLLHUP.
static void update_waiter(struct fl_poll_source *s, unsigned mask) {
    int ready = mask & (s->interest | RECHECK);
    if (zx_object_signal(s->handle, ready ? 0 : ZX_USER_SIGNAL_0, ready ? ZX_USER_SIGNAL_0 : 0))
        __builtin_trap();
}
static void publish(struct fl_socket_watch *w, unsigned mask) {
    w->ready = mask;
    ++w->revision;
    for (struct fl_poll_source *s = w->waiters; s; s = s->next)
        update_waiter(s, mask);
}
static void notify(void *node, unsigned mask, int append) {
    if (!node)
        return;
    pthread_mutex_lock(&watches_lock);
    for (struct fl_socket_watch *w = watches; w; w = w->next)
        if (w->node == node)
            publish(w, append ? w->ready | mask : mask);
    pthread_mutex_unlock(&watches_lock);
}
void liblinux_pal_sync_wakeup_trad(void *node, unsigned revents, unsigned flags) {
    (void)flags; // HM network boost is a scheduling hint, not a readiness bit.
    notify(node, revents, 0);
}
void liblinux_pal_append_wakeup_trad(void *node, unsigned revents, unsigned flags) {
    (void)flags;
    notify(node, revents, 1);
}
int fl_socket_watch_attach(struct fl_socket_watch **slot, void *node, void *file, fl_socket_query query) {
    if (!slot || !node || !file || !query)
        return -22;
    if (*slot)
        return -16;
    struct fl_socket_watch *w = calloc(1, sizeof *w);
    if (!w)
        return -12;
    w->refs = 1;
    w->node = node;
    w->file = file;
    w->query = query;
    pthread_mutex_lock(&watches_lock);
    w->next = watches;
    watches = w;
    publish(w, RECHECK);
    pthread_mutex_unlock(&watches_lock);
    *slot = w;
    return 0;
}
void fl_socket_watch_detach(struct fl_socket_watch **slot) {
    struct fl_socket_watch *w = *slot;
    if (!w)
        return;
    pthread_mutex_lock(&watches_lock);
    struct fl_socket_watch **link = &watches;
    while (*link != w)
        link = &(*link)->next;
    *link = w->next;
    // A pending wait owns a reference, even if the FD is immediately reused.
    w->file = NULL;
    publish(w, 32);
    pthread_mutex_unlock(&watches_lock);
    if (!--w->refs)
        free(w);
    *slot = NULL;
}
static void refresh(struct fl_socket_watch *w) {
    pthread_mutex_lock(&watches_lock);
    if (w->ready & RECHECK) {
        unsigned long revision = w->revision;
        pthread_mutex_unlock(&watches_lock);
        // The vendor poll path can synchronously call sync_wakeup_trad.
        unsigned mask = w->query(w->file);
        pthread_mutex_lock(&watches_lock);
        if (revision == w->revision)
            publish(w, mask & ~RECHECK);
    }
    pthread_mutex_unlock(&watches_lock);
}

int fl_poll_subscribe(struct fl_poll_source *s, unsigned events) {
    struct fl_socket_watch *w = s->socket;
    if (zx_event_create(0, &s->handle)) {
        s->socket = NULL;
        return -12;
    }
    ++w->refs;
    s->interest = (events & 0xffffu & ~RECHECK) | FL_POLL_ERR | FL_POLL_HUP | FL_POLL_NVAL;
    pthread_mutex_lock(&watches_lock);
    s->next = w->waiters;
    w->waiters = s;
    update_waiter(s, w->ready);
    pthread_mutex_unlock(&watches_lock);
    refresh(w);
    return 0;
}
unsigned fl_poll_sample(struct fl_poll_source *s) {
    struct fl_socket_watch *w = s->socket;
    refresh(w);
    pthread_mutex_lock(&watches_lock);
    unsigned result = w->ready & s->interest;
    pthread_mutex_unlock(&watches_lock);
    return result;
}
void fl_poll_unsubscribe(struct fl_poll_source *s) {
    struct fl_socket_watch *w = s->socket;
    pthread_mutex_lock(&watches_lock);
    struct fl_poll_source **link = &w->waiters;
    while (*link != s)
        link = &(*link)->next;
    *link = s->next;
    s->socket = NULL;
    pthread_mutex_unlock(&watches_lock);
    if (!--w->refs)
        free(w);
}

// Probe an arbitrary set without allocating a port or blocking under the
// file gate. A timeout must reach the caller even when n exceeds the vDSO
// limit. Returning success here without a ready bit would spin under the gate.
static int probe_all(zx_wait_item_t *items, size_t n) {
    int ready = 0;
    for (size_t base = 0; base < n; base += ZX_WAIT_MANY_MAX_ITEMS) {
        size_t batch = n - base;
        if (batch > ZX_WAIT_MANY_MAX_ITEMS)
            batch = ZX_WAIT_MANY_MAX_ITEMS;
        int rc = zx_object_wait_many(items + base, batch, 0);
        if (rc && rc != ZX_ERR_TIMED_OUT)
            return rc;
        if (!rc)
            ready = 1;
    }
    return ready ? ZX_OK : ZX_ERR_TIMED_OUT;
}

// Block only after dropping the guest gate. Every subscribed object is
// independently pinned. The port is canceled on all return paths before
// the pinned handles are released. A packet is only a wakeup hint.
static int wait_all(zx_wait_item_t *items, size_t n, zx_time_t deadline) {
    if (n <= ZX_WAIT_MANY_MAX_ITEMS)
        return zx_object_wait_many(items, n, deadline);
    zx_handle_t port;
    int rc = zx_port_create(0, &port);
    if (rc)
        return rc;
    for (size_t i = 0; !rc && i < n; ++i)
        rc = zx_object_wait_async(items[i].handle, port, i, items[i].waitfor, 0);
    zx_port_packet_t packet;
    if (!rc)
        rc = zx_port_wait(port, deadline, &packet);
    zx_handle_close(port);
    return rc;
}

long fl_poll_wait(struct fl_pollfd *user, unsigned count, zx_time_t deadline, zx_handle_t wake,
                  fl_poll_lookup lookup, void (*unlock)(void), void (*lock)(void)) {
    // Like fs/select.c, keep common polls on the stack. Larger sets use
    // one zero-filled allocation with checked sizes, not three per wait.
    enum { INLINE_FDS = 8 };
    struct fl_poll_source local_sources[INLINE_FDS] = {0}, *sources = local_sources;
    struct fl_pollfd local_fds[INLINE_FDS], *fds = local_fds;
    zx_wait_item_t local_items[INLINE_FDS + 1] = {0}, *items = local_items;
    unsigned char local_owned[INLINE_FDS], *owned = local_owned;
    void *allocated = NULL;
    if (count > INLINE_FDS) {
        const size_t stride = sizeof *sources + sizeof *fds + sizeof *items + sizeof *owned;
        if ((size_t)count > (SIZE_MAX - sizeof *items) / stride)
            return -12;
        allocated = calloc(1, (size_t)count * stride + sizeof *items);
        if (!allocated)
            return -12;
        sources = allocated;
        fds = (void *)(sources + count);
        items = (void *)(fds + count);
        owned = (unsigned char *)(items + count + 1);
    }
    long rc;
    size_t n = 0;
    rc = -14;
    if (count && __arch_copy_from_user(fds, user, count * sizeof *fds))
        goto done;
    for (unsigned i = 0; i < count; i++) {
        struct fl_pollfd *p = &fds[i];
        p->revents = 0;
        if (p->fd < 0)
            continue;
        struct fl_poll_source *s = &sources[i];
        rc = lookup(p, s);
        if (rc) {
            s->handle = 0;
            s->socket = NULL;
            p->revents = FL_POLL_NVAL;
        }
        if (p->revents)
            deadline = 0;
        if (!s->socket && !s->handle) {
            s->handle = 0;
            continue;
        }
        zx_signals_t mask = fl_poll_signals(s, p->events);
        if (s->socket) {
            rc = fl_poll_subscribe(s, p->events);
            if (rc)
                goto done;
            items[n] = (zx_wait_item_t){.handle = s->handle, .waitfor = ZX_USER_SIGNAL_0};
            owned[n++] = 1;
            continue;
        }
        if (!mask) {
            s->handle = 0;
            continue;
        }
        zx_rights_t rights = ZX_RIGHT_WAIT | (s->priority ? ZX_RIGHT_SIGNAL : 0);
        if (zx_handle_duplicate(s->handle, rights, &items[n].handle)) {
            // Default channel rights omit ZX_RIGHT_DUPLICATE. Borrow the
            // still-valid handle for each kernel wait and never close it.
            zx_info_handle_basic_t info;
            if (zx_object_get_info(s->handle, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
                s->handle = 0;
                p->revents = FL_POLL_NVAL;
                deadline = 0;
                continue;
            }
            items[n].handle = s->handle;
            owned[n++] = 0;
        } else {
            owned[n++] = 1;
        }
        items[n - 1].waitfor = mask;
    }
    items[n] = (zx_wait_item_t){.handle = wake, .waitfor = ZX_USER_SIGNAL_0};
retry:
    for (size_t i = 0; i <= n; ++i)
        items[i].pending = 0;
    // Keep the same subscriptions and guest input across the readiness
    // probe. Only count a scheduler block if a wait is actually needed.
    int status = probe_all(items, n + 1);
    if (status == ZX_ERR_TIMED_OUT && deadline > zx_clock_get_monotonic()) {
        unlock();
        status = wait_all(items, n + 1, deadline);
        lock();
        // A shared level can disappear while reacquiring the file gate.
        if (!status || status == ZX_ERR_TIMED_OUT)
            status = probe_all(items, n + 1);
    }
    if (status && status != ZX_ERR_TIMED_OUT) {
        rc = -5;
        goto done;
    }
    rc = 0;
    size_t j = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct fl_pollfd *p = &fds[i];
        struct fl_poll_source *s = &sources[i];
        if (s->handle) {
            zx_signals_t seen = items[j++].pending;
            if (s->socket) {
                p->revents = fl_poll_sample(s);
            } else {
                p->revents |= fl_poll_ready(s, p->events, seen);
                if (seen & s->priority && (p->events & FL_POLL_PRI))
                    zx_object_signal(items[j - 1].handle, s->priority, 0);
            }
        }
        rc += !!p->revents;
    }
    if (!rc && (items[n].pending & ZX_USER_SIGNAL_0))
        rc = -4;
    if (!rc && zx_clock_get_monotonic() < deadline)
        goto retry;
    for (unsigned i = 0; i < count; ++i) {
        struct fl_pollfd *p = &fds[i];
        if (__arch_copy_to_user(&user[i].revents, &p->revents, sizeof p->revents)) {
            rc = -14;
            break;
        }
    }
done:
    for (unsigned i = 0; i < count; ++i)
        if (sources[i].socket)
            fl_poll_unsubscribe(&sources[i]);
    for (size_t i = 0; i < n; ++i)
        if (owned[i])
            zx_handle_close(items[i].handle);
    free(allocated);
    return rc;
}
