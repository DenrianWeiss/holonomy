#include "../ipc/virgl.h"
#ifndef FL_HUB_FUTEX_HOST_TEST
#include "policy.h"
#include <liblinux/terminal.h>
#include "inet.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
// Per-VM name registry using kernel-assigned txids. Guest endpoints and
// restricted VMO handles only. No host sockets or persistent namespace.
#include "hub.h"
#include <threads.h>
#include <stdatomic.h>
#include <pthread.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>
#include <zircon/syscalls/port.h>
#ifndef FL_HUB_FUTEX_HOST_TEST
// Huawei Linux 6.6 mm/shmem.c: half the RAM pages on ARM64 without
// highmem. Keep the combined directory and bundle cookies representable.
unsigned hub_inode_limit(void) {
    uint64_t pages = zx_system_get_physmem() / zx_system_get_page_size();
    uint64_t limit = pages / 2;
#ifdef FL_TEST_INODE_LIMIT
    if (limit > FL_TEST_INODE_LIMIT)
        limit = FL_TEST_INODE_LIMIT;
#endif
    if (limit > UINT32_MAX - HUB_BUNDLE_LIMIT)
        limit = UINT32_MAX - HUB_BUNDLE_LIMIT;
    return (unsigned)limit;
}

// A lookup may hold a pointer across registry unlock or a descriptor's
// entire lifetime. Reserve stable addresses and commit pages on first use.
void *hub_slot_storage(size_t stride) {
    unsigned count = hub_inode_limit();
    if (!stride || !count || stride > SIZE_MAX / count)
        return NULL;
    zx_handle_t vmo;
    size_t bytes = count * stride;
    if (zx_vmo_create(bytes, 0, &vmo))
        return NULL;
    uintptr_t base;
    zx_status_t rc = zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                                 0, vmo, 0, bytes, &base);
    zx_handle_close(vmo);
    return rc ? NULL : (void *)base;
}
#endif
extern void guest_ids(unsigned *, unsigned *, unsigned *);
// Weak-import hooks implemented by files.c/openat2.inc and selinuxfs/policy.c.
// Probe binaries linking hub.c without the full runner leave them NULL.
#if defined(__APPLE__)
#define HUB_LABEL_WEAK_IMPORT __attribute__((weak_import))
#else
#define HUB_LABEL_WEAK_IMPORT __attribute__((weak))
#endif
int vfs_socket_parent_label(const char *path, char out[256]) HUB_LABEL_WEAK_IMPORT;
int security_socket_initial_label(const char *subject, const char *parent, const char *name,
                                  char *label, size_t capacity) HUB_LABEL_WEAK_IMPORT;
int security_inode_create_label(const char *subject, const char *parent, const char *path,
                                const char *name, unsigned mode, const char *filesystem_type,
                                char *label, size_t capacity) HUB_LABEL_WEAK_IMPORT;
struct request {
    unsigned txid;
    struct peer_info peer;
    int bind;
    uint64_t ticket;
    char path[512];
};
#ifdef FL_HUB_FUTEX_HOST_TEST
static _Thread_local zx_handle_t registry;
#else
static zx_handle_t registry;
#endif
static zx_handle_t hub_inet_ctrl;

// A process-shared futex is a (VMO koid, byte offset) key.  The registry
// channel is never held while a guest sleeps: REGISTER and CANCEL bracket a
// local event wait.  Every state transition below is serialized by futex_gate.
enum {
    HUB_FUTEX_REGISTER = -140,
    HUB_FUTEX_WAKE = -141,
    HUB_FUTEX_CANCEL = -142,
    HUB_FUTEX_REQUEUE = -143,
    HUB_FUTEX_CMP_REQUEUE = -144,
    HUB_FUTEX_WAKE_OP = -145,
};
struct hub_futex_message {
    struct request req;
    uint64_t koid, offset, second_koid, second_offset, id;
    uint32_t value, mask, count, count2, encoded;
};
struct hub_futex_reply {
    unsigned txid;
    int status;
    uint64_t id;
};
struct hub_futex_key {
    uint64_t koid, offset;
    zx_handle_t vmo;
    uintptr_t mapping;
    _Atomic uint32_t *word;
    unsigned refs;
    int writable;
    struct hub_futex_waiter *waiters;
    struct hub_futex_key *next;
};
struct hub_futex_waiter {
    uint64_t id;
    zx_handle_t server, event;
    uint32_t mask;
    int done;
    struct hub_futex_key *key;
    struct hub_futex_waiter *next_key, *next_all;
};
static pthread_mutex_t futex_gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t futex_rpc_gate = PTHREAD_MUTEX_INITIALIZER;
static struct hub_futex_key *futex_keys;
static struct hub_futex_waiter *futex_waiters;
static uint64_t futex_next_id;

static void futex_key_release_locked(struct hub_futex_key *key) {
    if (!key || --key->refs)
        return;
    struct hub_futex_key **link = &futex_keys;
    while (*link && *link != key)
        link = &(*link)->next;
    if (*link)
        *link = key->next;
    zx_vmar_unmap(zx_vmar_root_self(), key->mapping, 4096);
    zx_handle_close(key->vmo);
    free(key);
}

// Takes ownership of vmo.  The received handle is checked against the live
// object identity and size even when another waiter already created this key.
static int futex_key_acquire_locked(zx_handle_t vmo, uint64_t koid, uint64_t offset,
                                    int require_write, struct hub_futex_key **out) {
    *out = NULL;
    zx_info_handle_basic_t info;
    uint64_t size;
    if (!vmo || (offset & 3) || zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info,
                                                  sizeof info, NULL, NULL) ||
        info.koid != koid || zx_vmo_get_size(vmo, &size) || offset > size || size - offset < 4 ||
        // A cached writable mapping belongs to the broker. Check this request first.
        !(info.rights & ZX_RIGHT_READ) || (require_write && !(info.rights & ZX_RIGHT_WRITE))) {
        zx_handle_close(vmo);
        return -14;
    }
    for (struct hub_futex_key *key = futex_keys; key; key = key->next) {
        if (key->koid == koid && key->offset == offset) {
            if ((info.rights & ZX_RIGHT_WRITE) && !key->writable) {
                uintptr_t mapping = 0;
                uint64_t page = offset & ~4095ULL;
                if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                                0, vmo, page, 4096, &mapping)) {
                    zx_handle_close(vmo);
                    return -12;
                }
                zx_vmar_unmap(zx_vmar_root_self(), key->mapping, 4096);
                zx_handle_close(key->vmo);
                key->mapping = mapping;
                key->word = (_Atomic uint32_t *)(mapping + (offset - page));
                key->vmo = vmo;
                key->writable = 1;
            } else {
                zx_handle_close(vmo);
            }
            ++key->refs;
            *out = key;
            return 0;
        }
    }
    struct hub_futex_key *key = calloc(1, sizeof *key);
    if (!key) {
        zx_handle_close(vmo);
        return -12;
    }
    uintptr_t mapping = 0;
    uint64_t page = offset & ~4095ULL;
    unsigned permissions = ZX_VM_PERM_READ | ((info.rights & ZX_RIGHT_WRITE) ? ZX_VM_PERM_WRITE : 0);
    if (zx_vmar_map(zx_vmar_root_self(), permissions, 0, vmo, page, 4096, &mapping)) {
        free(key);
        zx_handle_close(vmo);
        return -12;
    }
    key->koid = koid;
    key->offset = offset;
    key->vmo = vmo;
    key->mapping = mapping;
    key->word = (_Atomic uint32_t *)(mapping + (offset - page));
    key->refs = 1;
    key->writable = !!(info.rights & ZX_RIGHT_WRITE);
    key->next = futex_keys;
    futex_keys = key;
    *out = key;
    return 0;
}

static void futex_unlink_key_waiter_locked(struct hub_futex_waiter *waiter) {
    struct hub_futex_waiter **link = &waiter->key->waiters;
    while (*link && *link != waiter)
        link = &(*link)->next_key;
    if (*link)
        *link = waiter->next_key;
    waiter->next_key = NULL;
}

static void futex_free_waiter_locked(struct hub_futex_waiter *waiter) {
    struct hub_futex_waiter **link = &futex_waiters;
    while (*link && *link != waiter)
        link = &(*link)->next_all;
    if (*link)
        *link = waiter->next_all;
    if (!waiter->done)
        futex_unlink_key_waiter_locked(waiter);
    futex_key_release_locked(waiter->key);
    zx_handle_close(waiter->event);
    free(waiter);
}

static void futex_disconnect(zx_handle_t server) {
    pthread_mutex_lock(&futex_gate);
    for (;;) {
        struct hub_futex_waiter *victim = NULL;
        for (struct hub_futex_waiter *w = futex_waiters; w; w = w->next_all)
            if (w->server == server) {
                victim = w;
                break;
            }
        if (!victim)
            break;
        futex_free_waiter_locked(victim);
    }
    pthread_mutex_unlock(&futex_gate);
}

static uint32_t futex_select_locked(struct hub_futex_key *key, uint32_t count, uint32_t mask) {
    uint32_t woken = 0;
    struct hub_futex_waiter **link = &key->waiters;
    while (*link && woken < count) {
        struct hub_futex_waiter *w = *link;
        if (!(w->mask & mask)) {
            link = &w->next_key;
            continue;
        }
        *link = w->next_key;
        w->next_key = NULL;
        w->done = 1;
        // The count is committed before the signal. CANCEL observes done and
        // resolves a simultaneous timeout in favor of this exact wake.
        zx_object_signal(w->event, 0, ZX_USER_SIGNAL_0);
        ++woken;
    }
    return woken;
}

static int futex_compare_word(const struct hub_futex_key *key, int expected) {
    return atomic_load_explicit(key->word, memory_order_acquire) == (uint32_t)expected ? 0 : -11;
}

static int futex_wake_op_value(struct hub_futex_key *key, uint32_t encoded) {
    unsigned op = (encoded >> 28) & 7, cmp = (encoded >> 24) & 15;
    uint32_t arg = (int32_t)(encoded << 8) >> 20;
    int32_t expected = (int32_t)(encoded << 20) >> 20;
    if (op > 4 || cmp > 5)
        return -38;
    if (encoded & 0x80000000u)
        arg = 1u << (arg & 31);
    int32_t before;
    switch (op) {
    case 0: before = atomic_exchange(key->word, arg); break;
    case 1: before = atomic_fetch_add(key->word, arg); break;
    case 2: before = atomic_fetch_or(key->word, arg); break;
    case 3: before = atomic_fetch_and(key->word, ~arg); break;
    default: before = atomic_fetch_xor(key->word, arg); break;
    }
    switch (cmp) {
    case 0: return before == expected;
    case 1: return before != expected;
    case 2: return before < expected;
    case 3: return before <= expected;
    case 4: return before >= expected;
    default: return before > expected;
    }
}

// Returns one for futex messages and consumes all received handles.  No path
// sleeps, calls back into a runner, or waits for a guest-owned event.
static int futex_dispatch(zx_handle_t server, const struct hub_futex_message *message,
                          zx_handle_t *handles, uint32_t received, struct hub_futex_reply *reply) {
    int op = message->req.bind;
    if (op < HUB_FUTEX_WAKE_OP || op > HUB_FUTEX_REGISTER)
        return 0;
    reply->txid = message->req.txid;
    reply->status = -22;
    reply->id = 0;
    unsigned wanted = op == HUB_FUTEX_REGISTER || op == HUB_FUTEX_WAKE_OP ||
                      op == HUB_FUTEX_REQUEUE || op == HUB_FUTEX_CMP_REQUEUE ? 2u :
                      op == HUB_FUTEX_WAKE ? 1u : 0u;
    if (received != wanted) {
        zx_handle_close_many(handles, received);
        return 1;
    }
    pthread_mutex_lock(&futex_gate);
    if (op == HUB_FUTEX_CANCEL) {
        for (struct hub_futex_waiter *w = futex_waiters; w; w = w->next_all)
            if (w->server == server && w->id == message->id) {
                reply->status = w->done ? 0 : 1;
                futex_free_waiter_locked(w);
                pthread_mutex_unlock(&futex_gate);
                return 1;
            }
        // A duplicate/late cancel is harmless; a dead peer is reaped below.
        reply->status = 1;
        pthread_mutex_unlock(&futex_gate);
        return 1;
    }
    if (op == HUB_FUTEX_WAKE && (!message->mask || message->count > INT32_MAX)) {
        zx_handle_close(handles[0]);
        pthread_mutex_unlock(&futex_gate);
        return 1;
    }
    if (op == HUB_FUTEX_REGISTER && !message->mask) {
        zx_handle_close_many(handles, received);
        pthread_mutex_unlock(&futex_gate);
        return 1;
    }
    struct hub_futex_key *first = NULL;
    int rc = futex_key_acquire_locked(handles[0], message->koid, message->offset, 0, &first);
    handles[0] = 0;
    if (rc) {
        if (op == HUB_FUTEX_REGISTER)
            zx_handle_close(handles[1]);
        else if (wanted == 2)
            zx_handle_close(handles[1]);
        reply->status = rc;
        pthread_mutex_unlock(&futex_gate);
        return 1;
    }
    if (op == HUB_FUTEX_WAKE) {
        reply->status = (int)futex_select_locked(first, message->count, message->mask);
        futex_key_release_locked(first);
        pthread_mutex_unlock(&futex_gate);
        return 1;
    }
    if (op == HUB_FUTEX_REGISTER) {
        rc = futex_compare_word(first, (int)message->value);
        struct hub_futex_waiter *w = rc ? NULL : calloc(1, sizeof *w);
        if (!rc && !w)
            rc = -12;
        if (!rc) {
            w->id = ++futex_next_id;
            if (!w->id)
                w->id = ++futex_next_id;
            w->server = server;
            w->event = handles[1];
            w->mask = message->mask;
            w->key = first; // Transfer the acquired key reference to the waiter.
            w->next_key = first->waiters;
            first->waiters = w;
            w->next_all = futex_waiters;
            futex_waiters = w;
            reply->id = w->id;
        } else {
            zx_handle_close(handles[1]);
            futex_key_release_locked(first);
        }
        reply->status = rc;
        pthread_mutex_unlock(&futex_gate);
        return 1;
    }
    struct hub_futex_key *second = NULL;
    rc = futex_key_acquire_locked(handles[1], message->second_koid, message->second_offset,
                                  op == HUB_FUTEX_WAKE_OP, &second);
    handles[1] = 0;
    if (rc) {
        futex_key_release_locked(first);
        reply->status = rc;
        pthread_mutex_unlock(&futex_gate);
        return 1;
    }
    if (op == HUB_FUTEX_WAKE_OP) {
        if (message->count > INT32_MAX || message->count2 > INT32_MAX) {
            reply->status = -22;
        } else {
            if (!second->writable) {
                reply->status = -13;
            } else {
                int match = futex_wake_op_value(second, message->encoded);
                reply->status = match < 0 ? match :
                    (int)(futex_select_locked(first, message->count, UINT32_MAX) +
                          (match ? futex_select_locked(second, message->count2, UINT32_MAX) : 0));
            }
        }
    } else {
        if (first == second || message->count > INT32_MAX || message->count2 > INT32_MAX) {
            reply->status = -22;
        } else if (op == HUB_FUTEX_CMP_REQUEUE &&
                   (rc = futex_compare_word(first, (int)message->value))) {
            reply->status = rc;
        } else {
            uint32_t woken = futex_select_locked(first, message->count, UINT32_MAX);
            uint32_t moved = 0;
            while (moved < message->count2 && first->waiters) {
                struct hub_futex_waiter *w = first->waiters;
                first->waiters = w->next_key;
                w->next_key = second->waiters;
                second->waiters = w;
                ++second->refs;
                w->key = second;
                futex_key_release_locked(first);
                ++moved;
            }
            reply->status = (int)(woken + moved);
        }
    }
    futex_key_release_locked(first);
    futex_key_release_locked(second);
    pthread_mutex_unlock(&futex_gate);
    return 1;
}

static int futex_rpc(struct hub_futex_message *message, zx_handle_t *handles, unsigned handle_count,
                     struct hub_futex_reply *reply) {
    if (!registry)
        return -19;
    unsigned bytes = 0, replies = 0;
    zx_channel_call_args_t call = {
        .wr_bytes = message, .wr_num_bytes = sizeof *message,
        .wr_handles = handles, .wr_num_handles = handle_count,
        .rd_bytes = reply, .rd_num_bytes = sizeof *reply,
    };
    pthread_mutex_lock(&futex_rpc_gate);
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &replies);
    pthread_mutex_unlock(&futex_rpc_gate);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -110 : -5;
    if (bytes != sizeof *reply || replies)
        return -5;
    // Do not compare reply->txid with message->req.txid: channel_call writes
    // only the on-wire txid and leaves the caller's request buffer unchanged.
    return 0;
}

extern void fl_futex_signal_watch(zx_futex_t *, zx_handle_t) __attribute__((weak));
int hub_futex_shared_wait(zx_handle_t vmo, uint64_t koid, uint64_t offset, int value,
                          uint32_t mask, zx_time_t deadline, void (*boundary)(int)) {
    if (!mask) {
        zx_handle_close(vmo);
        return -22;
    }
    zx_handle_t event = 0, broker_event = 0;
    if (zx_event_create(0, &event) || zx_handle_duplicate(event, ZX_RIGHT_SAME_RIGHTS, &broker_event)) {
        if (event)
            zx_handle_close(event);
        zx_handle_close(vmo);
        return -12;
    }
    struct hub_futex_message message = {.req = {.bind = HUB_FUTEX_REGISTER}, .koid = koid,
        .offset = offset, .value = (uint32_t)value, .mask = mask};
    zx_handle_t handles[2] = {vmo, broker_event};
    struct hub_futex_reply reply = {0};
    int rc = futex_rpc(&message, handles, 2, &reply);
    if (rc) {
        // Failed writes retain ownership. A successful write with a malformed
        // reply consumed both handles, so only the RPC error path closes them.
        zx_handle_close_many(handles, 2);
        zx_handle_close(event);
        return rc;
    }
    if (reply.status || !reply.id) {
        zx_handle_close(event);
        return reply.status ? reply.status : -5;
    }
    int wait_rc;
    if (boundary && deadline > zx_clock_get_monotonic()) {
        boundary(1);
        zx_signals_t observed = 0;
        if (fl_futex_signal_watch)
            fl_futex_signal_watch(NULL, event);
        wait_rc = zx_object_wait_one(event, ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1, deadline, &observed);
        if (fl_futex_signal_watch)
            fl_futex_signal_watch(NULL, ZX_HANDLE_INVALID);
        if (!wait_rc && !(observed & ZX_USER_SIGNAL_0))
            wait_rc = ZX_ERR_CANCELED;
        boundary(0);
    } else {
        wait_rc = zx_object_wait_one(event, ZX_USER_SIGNAL_0, deadline, NULL);
    }
    memset(&message, 0, sizeof message);
    message.req.bind = HUB_FUTEX_CANCEL;
    message.id = reply.id;
    memset(&reply, 0, sizeof reply);
    int cancel_rc = futex_rpc(&message, NULL, 0, &reply);
    zx_handle_close(event);
    if (!cancel_rc && !reply.status)
        return 0; // Wake won the timeout/signal race.
    if (!wait_rc)
        return 0; // The local event was observed even if cleanup RPC failed.
    return wait_rc == ZX_ERR_TIMED_OUT ? -110 : -4;
}

int hub_futex_shared_wake(zx_handle_t vmo, uint64_t koid, uint64_t offset,
                          uint32_t count, uint32_t mask) {
    struct hub_futex_message message = {.req = {.bind = HUB_FUTEX_WAKE}, .koid = koid,
        .offset = offset, .count = count, .mask = mask};
    struct hub_futex_reply reply = {0};
    int rc = futex_rpc(&message, &vmo, 1, &reply);
    if (rc) {
        zx_handle_close(vmo);
        return rc;
    }
    return reply.status;
}

int hub_futex_shared_requeue(zx_handle_t source, uint64_t source_koid, uint64_t source_offset,
                             uint32_t wake_count, zx_handle_t destination, uint64_t destination_koid,
                             uint64_t destination_offset, uint32_t move_count, const int *expected) {
    struct hub_futex_message message = {
        .req = {.bind = expected ? HUB_FUTEX_CMP_REQUEUE : HUB_FUTEX_REQUEUE},
        .koid = source_koid, .offset = source_offset,
        .second_koid = destination_koid, .second_offset = destination_offset,
        .value = expected ? (uint32_t)*expected : 0, .mask = UINT32_MAX,
        .count = wake_count, .count2 = move_count,
    };
    zx_handle_t handles[2] = {source, destination};
    struct hub_futex_reply reply = {0};
    int rc = futex_rpc(&message, handles, 2, &reply);
    if (rc) {
        zx_handle_close_many(handles, 2);
        return rc;
    }
    return reply.status;
}

int hub_futex_shared_wake_op(zx_handle_t first, uint64_t first_koid, uint64_t first_offset,
                             uint32_t count, zx_handle_t second, uint64_t second_koid,
                             uint64_t second_offset, uint32_t count2, uint32_t encoded) {
    struct hub_futex_message message = {
        .req = {.bind = HUB_FUTEX_WAKE_OP}, .koid = first_koid, .offset = first_offset,
        .second_koid = second_koid, .second_offset = second_offset,
        .count = count, .count2 = count2, .encoded = encoded,
    };
    zx_handle_t handles[2] = {first, second};
    struct hub_futex_reply reply = {0};
    int rc = futex_rpc(&message, handles, 2, &reply);
    if (rc) {
        zx_handle_close_many(handles, 2);
        return rc;
    }
    return reply.status;
}

#ifndef FL_HUB_FUTEX_HOST_TEST
struct inet_hub_open {
    struct request req;
    int family, type, protocol;
    unsigned netns;
    uint64_t eff_caps;
};
struct inet_hub_reply {
    unsigned txid;
    int status;
};
void hub_set_inet_control(zx_handle_t h) {
    hub_inet_ctrl = h;
}
int hub_inet_open(int family, int type, int protocol, unsigned netns, zx_handle_t ch_srv, zx_handle_t *ev_out) {
    // Legacy ifindex caller retains the endpoint when there is no hub.
    if (!registry)
        return -ENODEV;
    return hub_inet_open_with_caps(family, type, protocol, 0, netns, ch_srv, ev_out);
}
int hub_inet_open_with_caps(int family, int type, int protocol, uint64_t caps, unsigned netns,
                            zx_handle_t ch_srv, zx_handle_t *ev_out) {
    if (!ch_srv)
        return -EINVAL;
    // Channels lack ZX_RIGHT_DUPLICATE. Move the endpoint exactly once.
    // channel_call consumes it even when the operation fails.
    int rc = !ev_out ? -EINVAL : !registry ? -ENODEV : inet_open_check(family, type, caps);
    if (ev_out)
        *ev_out = 0;
    if (rc) {
        zx_handle_close(ch_srv);
        return rc;
    }
    struct inet_hub_open msg = {
        .req = {.bind = INET_HUB_OPEN},
        .family = family, .type = type, .protocol = protocol, .eff_caps = caps, .netns = netns,
    };
    struct inet_hub_reply rep = {0};
    zx_handle_t ev = 0;
    unsigned bytes = 0, n = 0;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .wr_handles = &ch_srv, .wr_num_handles = 1,
                                   .rd_bytes = &rep, .rd_num_bytes = sizeof rep,
                                   .rd_handles = &ev, .rd_num_handles = 1};
    if (zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &n)) {
        if (n)
            zx_handle_close(ev);
        return -EIO;
    }
    if (bytes != sizeof rep || n != (rep.status == 0 ? 1u : 0u)) {
        if (n)
            zx_handle_close(ev);
        return -EIO;
    }
    if (rep.status)
        return rep.status;
    *ev_out = ev;
    return 0;
}
struct slot {
    char name[110];
    zx_handle_t sender;
    int type;
    struct peer_info peer;
};
enum { HUB_FORK = -20, HUB_BINDER_WATCH = -23, HUB_PARAMETER_FORK = -37 };
#include "node-meta.inc"
static struct sock_node_store sock_nodes;
static struct cg_label_store cg_labels;
static struct dev_meta_store dev_metas;
enum {
    HUB_NODE_META = -62,
    HUB_NODE_BIND = 1, HUB_NODE_STAT, HUB_NODE_LABEL_SET, HUB_NODE_LABEL_GET,
    HUB_NODE_LABEL_PRESENT, HUB_NODE_CHMOD, HUB_NODE_CHOWN, HUB_NODE_UNLINK,
    HUB_NODE_CG_LABEL_SET, HUB_NODE_CG_LABEL_GET, HUB_NODE_CG_LABEL_PRESENT,
    HUB_NODE_USER_SET, HUB_NODE_USER_GET, HUB_NODE_USER_REMOVE,
    HUB_NODE_LABEL_REMOVE, HUB_NODE_XATTR_LIST, HUB_NODE_DEV_META_CHANGE, HUB_NODE_DEV_META_GET
};
struct node_message {
    struct request req;
    unsigned op, flags, size, a, b, chmod_flag;
    struct hub_sock_info info, base;
    char key[256];
    char label[NODE_LABEL_CAP];
};
struct node_reply {
    unsigned txid;
    int status;
    struct hub_sock_info info;
    char label[NODE_LABEL_CAP];
    char list[SOCK_LIST_CAP];
};

static int attached, registry_owner;
static struct slot slots[768];
#define HUB_LISTENER_ATTACH (-49)
enum { HUB_LISTENER_MAX_EXTRA = 32 };
struct extra_listener { unsigned slot; zx_handle_t sender; };
static struct extra_listener extra_listeners[HUB_LISTENER_MAX_EXTRA];

// Under endpoint_gate. A hub listener channel handle has no DUPLICATE right,
// so processes that share a listener (fork inheritance) each hold their own
// channel pair into this table and share one logical accept queue.
static int extra_listener_live(const struct extra_listener *e) {
    return e->sender && zx_object_wait_one(e->sender, ZX_CHANNEL_PEER_CLOSED, 0, NULL) != 0;
}
static void extra_listener_clear(struct extra_listener *e) {
    if (e->sender)
        zx_handle_close(e->sender);
    e->sender = 0;
    e->slot = 0;
}
static void extra_listener_sweep(unsigned slot_idx) {
    for (unsigned j = 0; j < HUB_LISTENER_MAX_EXTRA; ++j)
        if (extra_listeners[j].sender && extra_listeners[j].slot == slot_idx &&
            !extra_listener_live(&extra_listeners[j]))
            extra_listener_clear(&extra_listeners[j]);
}
static void extra_listener_drop_slot(unsigned slot_idx) {
    for (unsigned j = 0; j < HUB_LISTENER_MAX_EXTRA; ++j)
        if (extra_listeners[j].sender && extra_listeners[j].slot == slot_idx)
            extra_listener_clear(&extra_listeners[j]);
}
// Caller closed and zeroed s->sender. Move one still-live consumer channel into
// primary so the endpoint stays alive while any inheriting process holds it.
static void extra_listener_promote(struct slot *s, unsigned slot_idx) {
    for (unsigned j = 0; j < HUB_LISTENER_MAX_EXTRA; ++j) {
        struct extra_listener *e = &extra_listeners[j];
        if (!e->sender)
            continue;
        if (e->slot != slot_idx || !extra_listener_live(e)) {
            extra_listener_clear(e);
            continue;
        }
        if (!s->sender) {
            s->sender = e->sender;
            e->sender = 0;
            e->slot = 0;
        }
    }
}

// Under endpoint_gate. Reap only after the last receiver (including any
// inherited or transferred copy) closes. Parameter VMOs are not endpoints.
static unsigned sweep_cursor;
static void endpoint_reap(unsigned budget) {
    unsigned count = sizeof slots / sizeof *slots;
    while (budget--) {
        unsigned idx = sweep_cursor;
        struct slot *s = slots + idx;
        sweep_cursor = (sweep_cursor + 1) % count;
        if (!s->sender || (s->type != 0 && s->type != 2))
            continue;
        if (s->type == 2) {
            extra_listener_sweep(idx);
            if (zx_object_wait_one(s->sender, ZX_CHANNEL_PEER_CLOSED, 0, NULL))
                continue;
            zx_handle_close(s->sender);
            s->sender = 0;
            extra_listener_promote(s, idx);
            if (!s->sender)
                extra_listener_drop_slot(idx);
            if (!s->sender)
                *s = (struct slot){0};
            continue;
        }
        if (!zx_object_wait_one(s->sender, ZX_SOCKET_PEER_CLOSED, 0, NULL)) {
            zx_handle_close(s->sender);
            *s = (struct slot){0};
        }
    }
}
// Single per-VM TEE listener. Capture credentials at listen, never at accept.
static struct peer_info tee_listener;
static unsigned listener_rr;
static int listener_send(zx_handle_t target, const struct peer_info *info,
                         zx_handle_t *result, zx_handle_t *control) {
    zx_handle_t peer[2], data, aux;
    if (zx_socket_create(0, &peer[0], &data))
        return 0;
    if (zx_socket_create(ZX_SOCKET_DATAGRAM, &peer[1], &aux)) {
        zx_handle_close(peer[0]);
        zx_handle_close(data);
        return 0;
    }
    if (zx_channel_write(target, 0, info, sizeof *info, peer, 2)) {
        zx_handle_close(data);
        zx_handle_close(aux);
        return 0;
    }
    *result = data;
    *control = aux;
    return 1;
}

struct endpoint_reply {
    unsigned txid;
    struct peer_info peer;
};
#define HUB_DATAGRAM_LOOKUP (-84)
#define HUB_PARAMETER_LOOKUP 4
struct endpoint_lookup_reply {
    unsigned txid;
    int status;
};
static mtx_t gate;
// slots and tee_listener never require the directory/transfer lock.
static mtx_t endpoint_gate;
static mtx_t fan_gate;
#include "binder-reply.inc"
#include "binder-dispatch.inc"
// A fork is not a new open. A supervisor may return an existing read
// view to the registry and get back that exact view plus one equal view.
// A name, koid or peer identity on its own grants no access. Never grant
// DUPLICATE, WRITE, EXECUTE or any other extra right to either recipient.
static const zx_rights_t parameter_rights =
    ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_TRANSFER;
static int parameter_view(const struct slot *slot, const struct request *req, zx_handle_t *result) {
    static const char prefix[] = "/dev/__parameters__/";
    if (slot->type != 4)
        return -ENOENT;
    if (!strncmp(req->path, "/dev/__parameters__/u:", sizeof("/dev/__parameters__/u:") - 1) &&
        (!memchr(req->peer.domain, 0, sizeof req->peer.domain) ||
         !security_can_map(req->peer.domain, req->path + sizeof prefix - 1)))
        return -EACCES;
    return zx_handle_duplicate(slot->sender, parameter_rights, result) ? -EIO : 0;
}
static void reply_parameter_fork(zx_handle_t server, const struct request *req, zx_handle_t original) {
    zx_handle_t pair[2] = {original, 0};
    zx_info_handle_basic_t proof, published;
    static const char prefix[] = "/dev/__parameters__/";
    if (original && memchr(req->path, 0, sizeof slots[0].name) &&
        !strncmp(req->path, prefix, sizeof prefix - 1) &&
        !zx_object_get_info(original, ZX_INFO_HANDLE_BASIC, &proof, sizeof proof, NULL, NULL) &&
        proof.type == ZX_OBJ_TYPE_VMO && proof.rights == parameter_rights) {
        mtx_lock(&endpoint_gate);
        for (unsigned i = 0; i < sizeof slots / sizeof *slots; ++i) {
            if (slots[i].type != 4 || strcmp(slots[i].name, req->path))
                continue;
            if (!zx_object_get_info(slots[i].sender, ZX_INFO_HANDLE_BASIC, &published,
                                    sizeof published, NULL, NULL) && published.koid == proof.koid)
                zx_handle_duplicate(slots[i].sender, proof.rights, &pair[1]);
            break;
        }
        mtx_unlock(&endpoint_gate);
    }
    zx_channel_write(server, 0, &req->txid, sizeof req->txid, pair, pair[1] ? 2 : !!original);
}
int hub_parameter_fork(const char *name, zx_handle_t *source, zx_handle_t *copy) {
    struct request req = {.bind = HUB_PARAMETER_FORK};
    if (!registry || !name || strlen(name) >= sizeof slots[0].name || !source || !*source ||
        !copy || source == copy)
        return -EINVAL;
    strcpy(req.path, name);
    unsigned txid, n = 0, bytes;
    zx_handle_t original = *source, reply[2] = {0};
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .wr_handles = &original, .wr_num_handles = 1,
                                   .rd_bytes = &txid, .rd_num_bytes = sizeof txid,
                                   .rd_handles = reply, .rd_num_handles = 2};
    *source = *copy = 0;
    // No file access or policy callback while the registry holds this
    // handle. Wait for the return transfer or registry closure.
    if (zx_channel_call(registry, 0, ZX_TIME_INFINITE, &call, &bytes, &n))
        return -EIO;
    *source = reply[0];
    if (n != 2)
        return -EACCES;
    *copy = reply[1];
    return 0;
}
#include "native-permissions.inc"
#include "spm.inc"
#include "native-file.inc"
// A zero-handle reply from the generic endpoint lookup is ambiguous.
// Distinguish an absent owner from a transport or handle allocation error.
struct watch_reply { uint32_t txid; int status; };
#include "context-wait.inc"
static void binder_watch_reply(zx_handle_t server, const struct request *req) {
    struct watch_reply reply = {req->txid, 1};
    zx_handle_t peer = 0;
    char name[48] = "binder.context";
    if (req->ticket == UINT64_MAX) {
        zx_time_t deadline;
        memcpy(&deadline, req->path, sizeof deadline);
        mtx_lock(&endpoint_gate);
        reply.status = context_subscribe(deadline, &peer);
        mtx_unlock(&endpoint_gate);
    } else if (req->ticket > UINT16_MAX) {
        reply.status = -EINVAL;
    } else {
        if (req->ticket)
            snprintf(name, sizeof name, "binder.%u", (unsigned)req->ticket);
        mtx_lock(&endpoint_gate);
        for (unsigned i = 0; i < sizeof slots / sizeof *slots; ++i) {
            if (strcmp(slots[i].name, name))
                continue;
            if (slots[i].type || !slots[i].sender)
                reply.status = -EIO;
            else
                reply.status = zx_handle_duplicate(slots[i].sender, ZX_RIGHT_WAIT | ZX_RIGHT_TRANSFER,
                                                   &peer) ? -ENOMEM : 0;
            break;
        }
        mtx_unlock(&endpoint_gate);
    }
    zx_channel_write(server, 0, &reply, sizeof reply, &peer, peer ? 1 : 0);
}

static int binder_watch_call(uint64_t owner, zx_handle_t *peer, zx_time_t deadline) {
    *peer = 0;
    struct request req = {.bind = HUB_BINDER_WATCH, .ticket = owner};
    if (owner == UINT64_MAX)
        memcpy(req.path, &deadline, sizeof deadline);
    struct watch_reply reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
                                   .rd_handles = peer, .rd_num_handles = 1};
    if (!registry || zx_channel_call(registry, 0, deadline, &call,
                                     &bytes, &handles))
        return -EIO;
    if (bytes != sizeof reply || handles != (reply.status == 0)) {
        if (handles)
            zx_handle_close(*peer);
        *peer = 0;
        return -EIO;
    }
    return reply.status;
}
int hub_binder_watch(unsigned owner, zx_handle_t *peer) {
    if (!peer || owner > UINT16_MAX)
        return -EINVAL;
    return binder_watch_call(owner, peer, zx_deadline_after(2000000000));
}
int hub_binder_wait_context(zx_time_t deadline) {
    zx_handle_t wait;
    int rc = binder_watch_call(UINT64_MAX, &wait, deadline);
    if (rc)
        return rc == 1 ? 0 : rc;
    rc = zx_object_wait_one(wait, ZX_USER_SIGNAL_0, deadline, NULL);
    zx_handle_close(wait);
    return !rc ? 0 : rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
}
#ifdef FL_NVE
#include "nve.inc"
#endif
#include "transit.inc"
#include "fanotify.inc"
#ifdef FL_CORE_IMAGES
#include "input.inc"
#endif
struct directory_message {
    struct request req;
    struct hub_dir dir;
    char destination[512];
};

#include "workspace-acl.h"
static const struct ws_acl *ws_acl_parent(const char *name);
#include "wsfile-registry.inc"

static void node_fill_info(struct hub_sock_info *out, const struct sock_node_entry *e) {
    *out = (struct hub_sock_info){e->mode, e->uid, e->gid, e->ino};
}

// Compute the pathname socket inode's initial SELinux label on the client side
// (creator guest_domain + local parent directory label + sock_file transition)
// so the hub can commit inode and label atomically under endpoint_gate.
static void sock_initial_label_fill(const char *path, char label[NODE_LABEL_CAP], unsigned *size) {
    label[0] = 0;
    *size = 0;
    if (!path || path[0] != '/' || strlen(path) < 2 || path[strlen(path) - 1] == '/' ||
        !vfs_socket_parent_label)
        return;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (!*base || !strcmp(base, ".") || !strcmp(base, ".."))
        return;
    char parent[256] = {0};
    if (vfs_socket_parent_label(path, parent) != 0)
        parent[0] = 0;
    char initial[256] = {0};
    // Use the same policy-verified create label as other inodes so a restorecon
    // target that relabelto denies (e.g. hilogControlPub) is assigned at bind
    // time and later restorecon is a same-label no-op. Fall back to pure socket
    // transition when weak create_label is unavailable (host hub tests).
    int got_create = 0;
    if (security_inode_create_label) {
        const char *fst = !strncmp(path, "/data/", 6) || !strncmp(path, "/storage/", 9) ? "ext4" : "tmpfs";
        if (security_inode_create_label(guest_domain(), parent[0] ? parent : NULL, path, base,
                                        0140777u, fst, initial, sizeof initial) == 0 && initial[0])
            got_create = 1;
    }
    if (!got_create && security_socket_initial_label)
        security_socket_initial_label(guest_domain(), parent[0] ? parent : NULL, base,
                                      initial, sizeof initial);
    // Default SELinux transition target for sock_file is the parent inode SID.
    if (!initial[0] && parent[0])
        strcpy(initial, parent);
    size_t len = strlen(initial) + 1;
    if (initial[0] && len < NODE_LABEL_CAP) {
        memcpy(label, initial, len);
        *size = (unsigned)len;
    }
}

static void reply_node_meta(zx_handle_t server, const struct node_message *m,
                            uint32_t received_count, zx_handle_t *handles) {
    struct node_reply reply = {.txid = m->req.txid};
    if (received_count) {
        zx_handle_close_many(handles, received_count);
        reply.status = -22;
    } else {
        mtx_lock(&endpoint_gate);
        if (m->op >= HUB_NODE_CG_LABEL_SET) {
            switch (m->op) {
            case HUB_NODE_CG_LABEL_SET:
                reply.status = cg_label_set_slot(&cg_labels, m->a, m->b, m->label, m->size, m->flags);
                break;
            case HUB_NODE_CG_LABEL_GET:
                reply.status = (int)cg_label_get_slot(&cg_labels, m->a, m->b, reply.label);
                break;
            case HUB_NODE_CG_LABEL_PRESENT:
                reply.status = cg_label_find_slot(&cg_labels, m->a, m->b) != NULL &&
                               cg_label_find_slot(&cg_labels, m->a, m->b)->label[0] ? 1 : 0;
                break;
            default:
                reply.status = -22;
                break;
            }
        } else if (!memchr(m->req.path, 0, sizeof m->req.path) ||
                   ((m->op == HUB_NODE_USER_SET || m->op == HUB_NODE_USER_GET ||
                     m->op == HUB_NODE_USER_REMOVE) && !memchr(m->key, 0, sizeof m->key))) {
            reply.status = -22;
        } else {
            struct sock_node_entry *e;
            switch (m->op) {
            case HUB_NODE_BIND:
                reply.status = sock_node_bind_entry(&sock_nodes, m->req.path, m->info.mode,
                                                   m->info.uid, m->info.gid);
                if (!reply.status) {
                    e = sock_node_entry_find(&sock_nodes, m->req.path);
                    if (e && m->size) {
                        int lrc = sock_node_initial_label_entry(e, m->label, m->size);
                        if (lrc) {
                            sock_node_unlink_entry(&sock_nodes, m->req.path);
                            reply.status = lrc;
                        }
                    }
                }
                if (!reply.status)
                    node_fill_info(&reply.info, sock_node_entry_find(&sock_nodes, m->req.path));
                break;
            case HUB_NODE_STAT:
                e = sock_node_entry_find(&sock_nodes, m->req.path);
                reply.status = e ? 0 : -2;
                if (e)
                    node_fill_info(&reply.info, e);
                break;
            case HUB_NODE_LABEL_SET:
                reply.status = sock_node_label_set_entry(sock_node_entry_find(&sock_nodes, m->req.path),
                                                        m->label, m->size, m->flags);
                break;
            case HUB_NODE_LABEL_GET:
                reply.status = (int)sock_node_label_get_entry(sock_node_entry_find(&sock_nodes, m->req.path),
                                                             reply.label);
                break;
            case HUB_NODE_LABEL_PRESENT:
                e = sock_node_entry_find(&sock_nodes, m->req.path);
                reply.status = e ? (e->label[0] ? 1 : 0) : -2;
                break;
            case HUB_NODE_CHMOD:
                e = sock_node_entry_find(&sock_nodes, m->req.path);
                reply.status = e ? 0 : -2;
                if (e)
                    e->mode = 0140000u | (m->info.mode & 07777u);
                break;
            case HUB_NODE_CHOWN:
                e = sock_node_entry_find(&sock_nodes, m->req.path);
                reply.status = e ? 0 : -2;
                if (e) {
                    if (m->info.uid != UINT32_MAX)
                        e->uid = m->info.uid;
                    if (m->info.gid != UINT32_MAX)
                        e->gid = m->info.gid;
                }
                break;
            case HUB_NODE_UNLINK:
                reply.status = sock_node_unlink_entry(&sock_nodes, m->req.path);
                // Unlink drops only the name. Existing connected senders
                // keep their peer and must never follow a replacement bind.
                if (!reply.status && m->req.path[0] == '/') {
                    for (unsigned i = 0; i < sizeof slots / sizeof *slots; ++i) {
                        if (slots[i].type || strcmp(slots[i].name, m->req.path))
                            continue;
                        zx_handle_close(slots[i].sender);
                        slots[i] = (struct slot){0};
                        break;
                    }
                }
                break;
            case HUB_NODE_USER_SET:
                reply.status = sock_user_set_entry(sock_node_entry_find(&sock_nodes, m->req.path),
                                                  m->key, m->label, m->size, m->flags);
                break;
            case HUB_NODE_USER_GET:
                reply.status = (int)sock_user_get_entry(sock_node_entry_find(&sock_nodes, m->req.path),
                                                       m->key, reply.label);
                break;
            case HUB_NODE_USER_REMOVE:
                reply.status = sock_user_remove_entry(sock_node_entry_find(&sock_nodes, m->req.path), m->key);
                break;
            case HUB_NODE_LABEL_REMOVE:
                reply.status = sock_label_remove_entry(sock_node_entry_find(&sock_nodes, m->req.path));
                break;
            case HUB_NODE_XATTR_LIST:
                reply.status = (int)sock_xattr_names(sock_node_entry_find(&sock_nodes, m->req.path), reply.list);
                break;
            case HUB_NODE_DEV_META_CHANGE: {
                struct dev_meta_entry base = {0};
                base.mode = m->base.mode;
                base.uid = m->base.uid;
                base.gid = m->base.gid;
                reply.status = dev_meta_change_entry(&dev_metas, m->req.path, &base, (int)m->chmod_flag,
                                                    m->info.uid, m->info.gid);
                if (!reply.status) {
                    struct dev_meta_entry *d = dev_meta_find(&dev_metas, m->req.path);
                    reply.info = (struct hub_sock_info){d->mode, d->uid, d->gid, 0};
                }
                break;
            }
            case HUB_NODE_DEV_META_GET: {
                struct dev_meta_entry *d = dev_meta_find(&dev_metas, m->req.path);
                reply.status = d ? 0 : -2;
                if (d)
                    reply.info = (struct hub_sock_info){d->mode, d->uid, d->gid, 0};
                break;
            }
            default:
                reply.status = -22;
                break;
            }
        }
        mtx_unlock(&endpoint_gate);
    }
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

#ifdef FL_CORE_IMAGES
// serve() processes one connection synchronously. Spread bundle operations
// (including pin, stage, verity and open) across lazily created endpoints sharded
// by path hash. All messages for the same path from this process hash to the same
// lane and keep FIFO order on its dedicated serve thread, while unrelated paths
// avoid head-of-line blocking on a single connection. They use per-object
// generations, not the registry's publisher lease or its per-connection
// sign_session. Never divert a directory mutation, an installer unlink or a
// /dev/code_sign session to these anonymous connections. Returned handles are
// borrowed from the lane cache; callers must never close them.
#define HUB_BUNDLE_IO_CHANNEL(path) bundle_io_channel_for(path)
// Eight concurrent code-sign jobs alternate fast metadata calls with slow
// seals. Keep unrelated paths moving even when all four volume workers are
// busy. Only touched shards allocate a connection and a server thread.
enum { BUNDLE_IO_LANES = 8 };
static _Atomic zx_handle_t bundle_io_clients[BUNDLE_IO_LANES];
static zx_handle_t bundle_io_channel_for(const char *path) {
    unsigned lane = 0;
    if (path) {
        uint64_t h = 14695981039346656037ULL;
        for (const unsigned char *s = (const unsigned char *)path; *s; ++s) {
            h ^= *s;
            h *= 1099511628211ULL;
        }
        lane = (unsigned)((h ^ (h >> 32)) % BUNDLE_IO_LANES);
    }
    if (!attached || registry_owner || !registry)
        return registry;
    zx_handle_t active = atomic_load(&bundle_io_clients[lane]);
    if (active)
        return active;
    zx_handle_t candidate = hub_client();
    if (!candidate)
        return registry; // No request has been sent. Never replay a mutation.
    if (atomic_compare_exchange_strong(&bundle_io_clients[lane], &active, candidate))
        return candidate;
    zx_handle_close(candidate);
    return active;
}
static zx_handle_t bundle_io_channel(void) __attribute__((unused));
static zx_handle_t bundle_io_channel(void) {
    return bundle_io_channel_for(NULL);
}
#endif
#include "bundles.inc"
static _Atomic zx_handle_t metadata_client;
static zx_handle_t metadata_channel(const char *path) {
    if (!attached || registry_owner || !path)
        return registry;
    zx_handle_t active = atomic_load(&metadata_client);
    // Once a child has a metadata connection, reuse it for all canonical
    // /data directory lookups and socket stat probes. Never create an extra
    // worker in each application merely because it touched /data.
    if (!hub_bundle_path(path)) {
        if (!active || strncmp(path, "/data/", 6))
            return registry;
        for (const char *part = path + 6;;) {
            size_t n = strcspn(part, "/");
            if (!n || n > 255 || (n == 1 && *part == '.') ||
                (n == 2 && !strncmp(part, "..", 2)))
                return registry;
            if (!part[n])
                break;
            part += n + 1;
        }
    }
    if (active)
        return active;
    zx_handle_t candidate = hub_client();
    if (!candidate)
        return registry;
    if (atomic_compare_exchange_strong(&metadata_client, &active, candidate))
        return candidate;
    zx_handle_close(candidate);
    return active;
}
#include "directories.inc"
#include "workspace-acl.inc"
#include "proc-global.inc"
#ifdef FL_CHILD
#include "workspace.inc"
#endif
#ifdef FL_CORE_IMAGES
#ifdef FL_CHILD
#include "el5-inspect.inc"
#include "fscrypt.inc"
#endif
#include "private-label.inc"
#ifdef FL_IZIRCONEE
#include "../../izirconee/include/iz.h"
#endif
#include "tee-store.inc"
#ifdef FL_IZIRCONEE
#include "iz-connect.inc"
#endif
#include "gadget.inc"
#include "usb.inc"
#include "hguard-watchdog.inc"
#include "hguard.inc"
#include "fom.inc"
#include "uevent.inc"
#include "bbox.inc"
enum { HUB_UNAME = -19 };
struct uname_reply { unsigned txid; int status; struct fl_utsname name; };

int hub_uname(struct fl_utsname *out) {
    if (!registry || !out)
        return -EINVAL;
    struct request req = {.bind = HUB_UNAME};
    struct uname_reply reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (!reply.status)
        *out = reply.name;
    return reply.status;
}
#endif
#ifdef FL_QOS_ROUTING
#include "qos-route.inc"
#endif
struct hub_connection {
    zx_handle_t server;
    struct directory_peer client;
};
static int serve(void *arg) {
    struct hub_connection connection = *(struct hub_connection *)arg;
    free(arg);
    zx_handle_t server = connection.server;
#ifdef FL_QOS_ROUTING
    unsigned qos_bound = 0;
#endif
#ifdef FL_CORE_IMAGES
    struct sign_session sign = {0};
    struct private_inode *private_files = NULL;
    struct hg_timer hguard = {0};
#endif

    for (;;) {
        zx_signals_t seen;
        zx_time_t deadline = ZX_TIME_INFINITE;
#ifdef FL_CORE_IMAGES
        if (hguard.timeout && !hguard.reported) {
            hg_check(&hguard, zx_clock_get_monotonic());
            if (!hguard.reported && hguard.deadline < deadline)
                deadline = hguard.deadline;
        }
#endif
        int status = zx_object_wait_one(server, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                                        deadline, &seen);
        if (status == ZX_ERR_TIMED_OUT)
            continue;
        if (status)
            break;
        if (!(seen & ZX_CHANNEL_READABLE))
            break;
        union {
            struct directory_message directory;
            struct ws_acl_message acl;
            struct hub_futex_message futex;
            struct node_message node;
            struct fan_request fan;
            struct inet_hub_open inet_open;
#ifdef FL_CHILD
            struct workspace_message workspace;
#endif
            struct hap_message hap;
            struct spm_message spm;
#ifdef FL_NVE
            struct nve_message nve;
#endif
#ifdef FL_CORE_IMAGES
#ifdef FL_CHILD
            struct el5_inspect_request inspect;
            struct crypt_message crypt;
#endif
            struct directory_label_request label;
            struct private_label_request private_label;
            struct store_message store;
            struct store_object_message store_object;
            struct volume_message volume;
            struct usb_message usb;
            struct parse_message parse;
            struct ext4_hub_msg ext4;
#endif
        } message;
        struct request *header = &message.directory.req;
        uint32_t bytes = 0, received_count = 0;
        zx_handle_t handles[3] = {0};
        if (zx_channel_read(server, 0, &message, handles, sizeof message, 3, &bytes, &received_count))
            break;
#ifdef FL_IZIRCONEE
        if(bytes==sizeof *header&&!received_count&&header->bind==HUB_IZ_CONNECT){
            iz_reply(server,&connection.client,header);
            continue;
        }
#endif
        if (bytes == sizeof message.futex) {
            struct hub_futex_reply response;
            if (futex_dispatch(server, &message.futex, handles, received_count, &response)) {
                zx_channel_write(server, 0, &response, sizeof response, NULL, 0);
                continue;
            }
        }
#ifdef FL_QOS_ROUTING
        if (bytes == sizeof *header && received_count == 1 &&
            (header->bind == HUB_QOS_REGISTER || header->bind == HUB_QOS_SEND)) {
            qos_route(server, &connection.client, header, handles[0], &qos_bound);
            continue;
        }
#endif
        if (bytes >= offsetof(struct request, bind) + sizeof header->bind &&
            header->bind == INET_HUB_OPEN) {
            struct inet_hub_reply response = {header->txid, -EINVAL};
            zx_handle_t ev = 0;
            if (bytes == sizeof message.inet_open && received_count == 1 && hub_inet_ctrl)
                response.status = inet_open_check(message.inet_open.family, message.inet_open.type,
                                                  message.inet_open.eff_caps);
            if (!response.status) {
                struct inet_ctrl_open creq = {
                    .magic = INET_CTRL_MAGIC, .txid = header->txid,
                    .family = message.inet_open.family,
                    .type = message.inet_open.type,
                    .protocol = message.inet_open.protocol,
                    .netns = message.inet_open.netns,
                    .eff_caps = message.inet_open.eff_caps,
                };
                struct inet_ctrl_reply crep = {0};
                uint32_t cbytes = 0, cn = 0;
                zx_handle_t cev = 0;
                zx_channel_call_args_t call = {
                    .wr_bytes = &creq, .wr_num_bytes = sizeof creq,
                    .wr_handles = handles, .wr_num_handles = 1,
                    .rd_bytes = &crep, .rd_num_bytes = sizeof crep,
                    .rd_handles = &cev, .rd_num_handles = 1,
                };
                static pthread_mutex_t inet_ctrl_lock = PTHREAD_MUTEX_INITIALIZER;
                pthread_mutex_lock(&inet_ctrl_lock);
                int crc = zx_channel_call(hub_inet_ctrl, 0, zx_deadline_after(10000000000LL),
                                          &call, &cbytes, &cn);
                pthread_mutex_unlock(&inet_ctrl_lock);
                handles[0] = 0; // consumed by zx_channel_call
                if (!crc && cbytes == sizeof crep && cn == (crep.status == 0 ? 1u : 0u)) {
                    response.status = crep.status;
                    if (!response.status && cev) {
                        ev = cev;
                        cev = 0;
                    }
                } else {
                    response.status = crc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
                }
                if (cev)
                    zx_handle_close(cev);
            }
            for (uint32_t i = 0; i < received_count; ++i)
                if (handles[i])
                    zx_handle_close(handles[i]);
            zx_handle_t out = response.status ? 0 : ev;
            zx_channel_write(server, 0, &response, sizeof response,
                             out ? &out : NULL, out ? 1u : 0u);
            continue;
        }
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
        if (bytes < offsetof(struct request, bind) + sizeof header->bind) {
            zx_handle_close_many(handles, received_count);
            fl_crypt_clear(&message, bytes);
            break;
        }
        if (header->bind == HUB_FSCRYPT) {
            zx_handle_close_many(handles, received_count);
            reply_fscrypt(server, &connection.client, &message.crypt, bytes, received_count);
            fl_crypt_clear(&message, bytes);
            continue;
        }
#endif
#ifdef FL_CHILD
        if (bytes == sizeof message.workspace && header->bind == HUB_WORKSPACE) {
            reply_workspace(server, &connection.client, &message.workspace, handles, received_count);
            continue;
        }
#endif
        if (header->bind == HUB_NODE_META && bytes == sizeof message.node) {
            reply_node_meta(server, &message.node, received_count, handles);
            continue;
        }
#ifdef FL_CORE_IMAGES
        if (bytes == sizeof *header && !received_count && header->bind == HUB_INPUT) {
            vi_reply_call(server, header);
            continue;
        }
#endif
        if (bytes == sizeof message.fan && !received_count && header->bind == HUB_FAN) {
            reply_fan(server, &message.fan);
            continue;
        }
        if (header->bind == HUB_SPM && !received_count &&
            bytes >= offsetof(struct spm_message, call.data) && bytes <= sizeof message.spm) {
            reply_spm(server, &message.spm, bytes);
            continue;
        }
        if (bytes == sizeof message.hap && !received_count && header->bind == HUB_HAP_UPDATE) {
            reply_hap(server, &message.hap);
            continue;
        }
        if (bytes == sizeof *header && received_count == 1 && header->bind == HUB_BINDER_ATTACH) {
            call_once(&binder_once, binder_port_init);
            binder_arm(handles[0]);
            continue;
        }
        if (bytes == sizeof *header && !received_count &&
            (header->bind == HUB_BINDER_REPLY || header->bind == HUB_BINDER_REPLY_LOOKUP)) {
            binder_respond(server, header->txid, header->ticket <= UINT32_MAX ? header->ticket : 0,
                           header->bind == HUB_BINDER_REPLY_LOOKUP);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_NATIVE_FILE_OPEN) {
            reply_native_file(server, header);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_PERMISSION_BIT) {
            reply_permission_bit(server, header);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_NATIVE_LOOKUP) {
            reply_permission(server, header);
            continue;
        }
#ifdef FL_NVE
        if (bytes == sizeof message.nve && !received_count && header->bind == HUB_NVE) {
            reply_nve(server, &message.nve);
            continue;
        }
#endif
        if (bytes == sizeof *header && !received_count &&
            (header->bind == HUB_PROC || header->bind == HUB_PROC_SET ||
             header->bind == HUB_PROC_EXT_READ || header->bind == HUB_PROC_EXT_WRITE ||
             header->bind == HUB_QUOTACTL)) {
            reply_global_proc(server, header);
            continue;
        }
#ifdef FL_CORE_IMAGES
        if (header->bind == HUB_TEE_OBJECT && !received_count &&
            bytes >= sizeof(struct request) + FL_STORE_OBJECT_REQUEST_SIZE &&
            bytes <= sizeof(struct request) + FL_STORE_OBJECT_REQUEST_SIZE + FL_STORE_OBJECT_CHUNK) {
            reply_store_object(server, &connection.client, &message.store_object, bytes);
            continue;
        }
        if (bytes == sizeof message.store && !received_count && header->bind == HUB_TEE_STORE) {
            reply_store(server, &connection.client, &message.store);
            continue;
        }
        if (bytes == sizeof message.private_label &&
            (header->bind == HUB_PRIVATE_LABEL || header->bind == HUB_PRIVATE_DROP)) {
            int rc = received_count == 1 ?
                change_private_label(&private_files, &message.private_label, handles[0]) : -EINVAL;
            zx_handle_close_many(handles, received_count);
            struct watch_reply response = {header->txid, rc};
            zx_channel_write(server, 0, &response, sizeof response, NULL, 0);
            continue;
        }
#ifdef FL_CHILD
        if (bytes == sizeof message.inspect && header->bind == HUB_EL5_INSPECT) {
            int rc = received_count ? -EINVAL :
                     inspect_el5_request(server, &connection.client, &message.inspect);
            zx_handle_close_many(handles, received_count);
            struct directory_label_result response = {header->txid, rc};
            zx_channel_write(server, 0, &response, sizeof response, NULL, 0);
            continue;
        }
#endif
        if (bytes == sizeof message.label && !received_count && header->bind == HUB_DIRECTORY_LABEL) {
            struct directory_label_result response = {header->txid, change_directory_label(server, &connection.client, &message.label)};
            zx_channel_write(server, 0, &response, sizeof response, NULL, 0);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_BBOX) {
            reply_bbox(server, header);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_UNAME) {
            struct uname_reply reply = {.txid = header->txid, .status = -ENODEV};
            if (volume_channel)
                reply.status = volume_op(21, 1, 0, &reply.name, sizeof reply.name);
            if (!reply.status)
                proc_uts_overlay(&reply.name);
            zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_HG_WATCHDOG) {
            reply_watchdog(server, header);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_HGUARD) {
            reply_hguard(server, header, &hguard);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == HUB_FOM) {
            reply_fom(server, header);
            continue;
        }
        if (bytes == sizeof *header && received_count <= 1 && header->bind == HUB_UEVENT) {
            reply_uevent(server, header, received_count ? handles[0] : 0);
            continue;
        }
        if (bytes == sizeof message.usb && !received_count && header->bind == USB_REQUEST) {
            reply_usb(server, &message.usb);
            continue;
        }
#ifdef FL_CORE_IMAGES
        if (header->bind == HUB_EXT4_REQUEST) {
            reply_ext4(server, &message.ext4, bytes, received_count, handles);
            continue;
        }
#endif
        if (bytes == sizeof *header && !received_count && header->bind <= SIGN_READ &&
            header->bind >= SIGN_CLOSE) {
            reply_sign(server, &sign, header, NULL, 0);
            continue;
        }
        if (bytes == sizeof message.parse && !received_count &&
            sign_operation(header->bind)) {
            reply_sign(server, &sign, header, message.parse.der, message.parse.length);
            continue;
        }
        if (bytes == sizeof *header && !received_count && header->bind == PROC_VERITY) {
            reply_proc(server, header);
            continue;
        }
        if (!received_count && bytes == volume_message_size(header->bind)) {
            reply_volume(server, &message.volume);
            continue;
        }
#endif
        if (bytes >= offsetof(struct ws_acl_message, bytes) && header->bind == HUB_WORKSPACE_ACL &&
            bytes - offsetof(struct ws_acl_message, bytes) == message.acl.length) {
            reply_ws_acl(server, &message.acl, handles, received_count);
            continue;
        }
        if (bytes == sizeof *header && header->bind == HUB_WS_LOCK && received_count == 1) {
            reply_ws_lock(server, header, handles[0]);
            continue;
        }
        if (bytes == sizeof message.directory && header->bind == HUB_WSFILE_PUBLISH) {
            for (unsigned j = 1; j < received_count; ++j)
                zx_handle_close(handles[j]);
            reply_wsfile_publish(server, &message.directory,
                                 received_count == 1 ? handles[0] : 0);
            continue;
        }
        if (bytes == sizeof message.directory && !received_count && header->bind == HUB_WSFILE_RENAME) {
            reply_wsfile_move(server, &message.directory);
            continue;
        }
        if (bytes == sizeof message.directory &&
            (header->bind == BUNDLE_MOVE || header->bind == BUNDLE_PUBLISH || header->bind == BUNDLE_SET_MODE ||
             header->bind == BUNDLE_OPEN || header->bind == BUNDLE_STAT)) {
            reply_bundle(server, &message.directory, handles, received_count);
            continue;
        }
        if (!received_count && bytes == sizeof message.directory && header->bind == -2) {
            reply_provision(server, &connection.client, &message.directory);
            continue;
        }
        if (bytes != sizeof *header) {
            zx_handle_close_many(handles, received_count);
            break;
        }
        struct request req = *header;
        if (req.bind == HUB_PARAMETER_FORK) {
            if (received_count > 1)
                zx_handle_close_many(handles, received_count);
            reply_parameter_fork(server, &req, received_count == 1 ? handles[0] : 0);
            continue;
        }
        if (req.bind >= HUB_WATCH_DROP && req.bind <= HUB_WATCH_PUBLISH) {
            unsigned expected = req.bind == HUB_WATCH_PUBLISH ? 2u : 1u;
            if (received_count != expected) {
                zx_handle_close_many(handles, received_count);
                struct watch_reply response = {req.txid, -EINVAL};
                zx_channel_write(server, 0, &response, sizeof response, NULL, 0);
                continue;
            }
            zx_handle_t result = 0;
            mtx_lock(&transit_gate);
            int status = watch_transfer(&req, handles, received_count, &result);
            mtx_unlock(&transit_gate);
            zx_handle_t reply[2] = {handles[0], req.bind == HUB_WATCH_PUBLISH ? handles[1] : result};
            unsigned count = reply[1] ? 2u : 1u;
            struct watch_reply response = {req.txid, status};
            zx_channel_write(server, 0, &response, sizeof response, reply, count);
            continue;
        }
        if (!received_count && req.bind == HUB_BINDER_WATCH) {
            binder_watch_reply(server, &req);
            continue;
        }
        if (!received_count && req.bind == HUB_FORK) {
            // Each runner needs an independent connection to the boot registry.
            zx_handle_t endpoint = hub_client();
            zx_channel_write(server, 0, &req.txid, sizeof req.txid, &endpoint, endpoint ? 1 : 0);
            continue;
        }
        if (!received_count && req.bind == HUB_LISTENER_ATTACH) {
            zx_handle_t extra_h = 0;
            unsigned free_e = HUB_LISTENER_MAX_EXTRA;
            if (memchr(req.path, 0, sizeof slots[0].name)) {
                mtx_lock(&endpoint_gate);
                unsigned count = sizeof slots / sizeof *slots, idx;
                for (idx = 0; idx < count; ++idx)
                    if (slots[idx].name[0] && slots[idx].type == 2 &&
                        !strcmp(slots[idx].name, req.path))
                        break;
                if (idx < count && slots[idx].sender &&
                    zx_object_wait_one(slots[idx].sender, ZX_CHANNEL_PEER_CLOSED, 0, NULL) != 0) {
                    extra_listener_sweep(idx);
                    for (unsigned j = 0; j < HUB_LISTENER_MAX_EXTRA; ++j)
                        if (!extra_listeners[j].sender) {
                            free_e = j;
                            break;
                        }
                    if (free_e < HUB_LISTENER_MAX_EXTRA &&
                        !zx_channel_create(0, &extra_listeners[free_e].sender, &extra_h)) {
                        extra_listeners[free_e].slot = idx;
                    } else if (free_e < HUB_LISTENER_MAX_EXTRA) {
                        if (extra_listeners[free_e].sender)
                            zx_handle_close(extra_listeners[free_e].sender);
                        extra_listeners[free_e].sender = 0;
                        extra_h = 0;
                    }
                }
                mtx_unlock(&endpoint_gate);
            }
            if (zx_channel_write(server, 0, &req.txid, sizeof req.txid,
                                 extra_h ? &extra_h : NULL, extra_h ? 1 : 0) && extra_h) {
                if (free_e < HUB_LISTENER_MAX_EXTRA) {
                    mtx_lock(&endpoint_gate);
                    extra_listener_clear(&extra_listeners[free_e]);
                    mtx_unlock(&endpoint_gate);
                }
            }
            continue;
        }
        if (!received_count && req.bind == -1) {
            reply_directory(server, &req);
            continue;
        }
        if (!received_count && req.bind == HUB_WSFILE_LOOKUP) {
            reply_wsfile_lookup(server, &req);
            continue;
        }
        if (!received_count && req.bind == -3) {
            reply_children(server, &connection.client, &req);
            continue;
        }
#ifdef FL_CHILD
        if (req.bind == HUB_INSTALLER_STAT || req.bind == HUB_INSTALLER_UNLINK) {
            if (received_count) {
                zx_handle_close_many(handles, received_count);
                struct bundle_reply reply = {.txid = req.txid, .status = -EINVAL};
                zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
            } else {
                reply_installer_file(server, &connection.client, &req);
            }
            continue;
        }
#endif
        if (received_count || req.bind >= STAGE) {
            zx_handle_t channel = 0;
            mtx_lock(&transit_gate);
            int status = transfer(&req, handles, received_count, &channel);
            struct transit_response response = {req.txid, status};
            int sent = zx_channel_write(server, 0, &response, sizeof response,
                                        &channel, channel ? 1 : 0);
            if (sent && !status && (req.bind == STAGE || req.bind == STAGE_EPOLL))
                transit_drop(transit_by_ticket(req.ticket));
            mtx_unlock(&transit_gate);
            for (unsigned j = 0; j < received_count; ++j)
                if (handles[j])
                    zx_handle_close(handles[j]);
            continue;
        }
        if (!memchr(req.path, 0, sizeof slots[0].name))
            break;
        zx_handle_t result = 0, control = 0;
#ifdef FL_CORE_IMAGES
        if (!strcmp(req.path, FL_VTEST_PATH) && req.bind == 0) {
            unsigned session = 0;
#if FL_HOST_DISPLAY
            int slot = memchr(req.peer.domain,0,sizeof req.peer.domain) ?
                fl_renderer_slot(req.peer.domain,req.peer.ids[1]) : -1;
            if (slot >= 0) result = vmux_connect(slot,&session);
#else
            unsigned first = 0;
            unsigned limit = req.peer.ids[1] == 1003 &&
                !strncmp(req.peer.domain,"u:r:render_service:s0",sizeof req.peer.domain)
                ? FL_VTEST_SESSIONS : 0;
            {
                for (unsigned i = first; i < limit; ++i) {
                    result = atomic_exchange(&vtest_stream[i], 0);
                    if (!result)
                        continue;
                    zx_signals_t signals = 0;
                    if (!zx_object_wait_one(result, ZX_USER_SIGNAL_0 | ZX_SOCKET_PEER_CLOSED,
                                            0, &signals) && !(signals & ZX_SOCKET_PEER_CLOSED)) {
                        session = i + 1;
                        break;
                    }
                    zx_handle_close(result);
                    result = 0;
                }
            }
#endif
            char note[96];
            int len = snprintf(note, sizeof note, "FL_VTEST hub pid=%u uid=%u online=%d session=%u\n",
                               req.peer.ids[0], req.peer.ids[1], !!result, session);
            if (len > 0 && (size_t)len < sizeof note)
                zx_debug_write(note, len);
            zx_channel_write(server, 0, &req.txid, sizeof req.txid, result ? &result : NULL, !!result);
            continue;
        }
#endif
        int tee = !strcmp(req.path, HUB_TEE_SOCKET);
        int dgram_lookup = req.bind == HUB_DATAGRAM_LOOKUP;
        int status_reply = dgram_lookup || req.bind == HUB_PARAMETER_LOOKUP;
        int lookup_status = -ENOENT;
        struct endpoint_reply response = {.txid = req.txid};
        if (tee && (!req.peer.ids[0] || !memchr(req.peer.domain, 0, sizeof req.peer.domain) ||
                    !req.peer.domain[0] || (req.bind != 2 && req.bind != 3) ||
                    (req.bind == 2 && (req.peer.ids[1] != HUB_TEE_UID ||
                                       strcmp(req.peer.domain, HUB_TEE_DOMAIN))))) {
            if (status_reply) {
                struct endpoint_lookup_reply dl = {req.txid, -EINVAL};
                zx_channel_write(server, 0, &dl, sizeof dl, NULL, 0);
            } else {
                zx_channel_write(server, 0, &req.txid, sizeof req.txid, NULL, 0);
            }
            continue;
        }
        mtx_lock(&endpoint_gate);
        unsigned count = sizeof slots / sizeof *slots, found = count, empty = count;
        int publishing = req.bind == 1 || req.bind == 2;
        if (publishing)
            endpoint_reap(4);
        for (unsigned i = 0; i < count; i++) {
            if (!slots[i].name[0]) {
                if (empty == count)
                    empty = i;
            } else if (!strcmp(slots[i].name, req.path)) {
                found = i;
                break;
            }
        }
        if (publishing && found == count && empty == count) {
            endpoint_reap(count);
            for (unsigned j = 0; j < count; ++j)
                if (!slots[j].name[0]) {
                    empty = j;
                    break;
                }
        }
        if (req.bind == 2 && found < count && slots[found].type == 2 &&
            !zx_object_wait_one(slots[found].sender, ZX_CHANNEL_PEER_CLOSED, 0, NULL)) {
            zx_handle_close(slots[found].sender);
            slots[found].sender = 0;
            extra_listener_promote(&slots[found], found);
            if (!slots[found].sender)
                slots[found] = (struct slot){0};
        }
        // Reclaimed slots can precede a live named endpoint.
        unsigned i = found == count ? empty : found;
        if (i < count)
            do {
                if (req.bind == 2) {
                    if (slots[i].sender)
                        break;
                    if (!zx_channel_create(0, &slots[i].sender, &result)) {
                        strcpy(slots[i].name, req.path);
                        slots[i].type = 2;
                        slots[i].peer = req.peer;
                        if (tee)
                            tee_listener = req.peer;
                    }
                } else if (req.bind == 3) {
                    if (slots[i].type != 2)
                        break;
                    response.peer = tee ? tee_listener : slots[i].peer;
                    extra_listener_sweep(i);
                    zx_handle_t targets[1 + HUB_LISTENER_MAX_EXTRA];
                    unsigned nt = 0;
                    if (slots[i].sender && zx_object_wait_one(slots[i].sender, ZX_CHANNEL_PEER_CLOSED, 0, NULL) != 0)
                        targets[nt++] = slots[i].sender;
                    for (unsigned j = 0; j < HUB_LISTENER_MAX_EXTRA; ++j)
                        if (extra_listeners[j].slot == i && extra_listener_live(&extra_listeners[j]))
                            targets[nt++] = extra_listeners[j].sender;
                    unsigned start = listener_rr++;
                    for (unsigned a = 0; a < nt; ++a)
                        if (listener_send(targets[(start + a) % nt], &req.peer, &result, &control))
                            break;
                } else if (req.bind == HUB_PARAMETER_LOOKUP) {
                    if (found < count)
                        lookup_status = parameter_view(&slots[i], &req, &result);
                } else if (dgram_lookup) {
                    int st = -ENOENT;
                    if (found < count && slots[i].type == 0) {
                        if (slots[i].sender &&
                            zx_object_wait_one(slots[i].sender, ZX_SOCKET_PEER_CLOSED, 0, NULL) == ZX_ERR_TIMED_OUT) {
                            if (zx_handle_duplicate(slots[i].sender, ZX_RIGHT_SAME_RIGHTS, &result))
                                st = -EIO;
                            else
                                st = 0;
                        } else {
                            st = -ECONNREFUSED;
                        }
                    }
                    lookup_status = st;
                } else if (slots[i].type != 0)
                    break;
                else if (req.bind) {
                    if (slots[i].sender) {
                        if (zx_object_wait_one(slots[i].sender, ZX_SOCKET_PEER_CLOSED, 0, NULL) ==
                            ZX_ERR_TIMED_OUT)
                            break;
                        zx_handle_close(slots[i].sender);
                        slots[i] = (struct slot){0};
                    }
                    if (!zx_socket_create(ZX_SOCKET_DATAGRAM, &slots[i].sender, &result))
                        strcpy(slots[i].name, req.path);
                } else if (slots[i].sender) {
                    // A closed receiver is no longer an addressable service.
                    // Existing connected clients keep their own peer handles.
                    if (zx_object_wait_one(slots[i].sender, ZX_SOCKET_PEER_CLOSED, 0, NULL)
                            == ZX_ERR_TIMED_OUT)
                        zx_handle_duplicate(slots[i].sender, ZX_RIGHT_SAME_RIGHTS, &result);
                    else {
                        zx_handle_close(slots[i].sender);
                        slots[i] = (struct slot){0};
                    }
                }
            } while (0);
        if (req.bind == 1 && result && !strcmp(req.path, "binder.context"))
            context_published();
        if (publishing && !result) {
            static unsigned misses;
            if (++misses <= 8 || !(misses & (misses - 1))) {
                char note[128];
                int len = snprintf(note, sizeof note, "FL_HUB_BIND_FAIL binder=%d full=%d conflict=%d n=%u\n",
                    !strncmp(req.path, "binder.", 7), i == count, found < count, misses);
                if (len > 0 && (size_t)len < sizeof note)
                    zx_debug_write(note, len);
            }
        }
        mtx_unlock(&endpoint_gate);
        if (status_reply) {
            struct endpoint_lookup_reply dl = {req.txid, result ? 0 : lookup_status};
            zx_channel_write(server, 0, &dl, sizeof dl, result ? &result : NULL, result ? 1 : 0);
        } else {
            zx_handle_t endpoints[] = {result, control};
            zx_channel_write(server, 0, &response, control ? sizeof response : sizeof req.txid,
                             endpoints, control ? 2 : result ? 1 : 0);
        }
    }

#ifdef FL_QOS_ROUTING
    qos_unregister(server, qos_bound);
#endif
#ifdef FL_CHILD
    if (connection.client.role &&
        !zx_object_wait_one(server, ZX_CHANNEL_PEER_CLOSED, 0, NULL)) {
        mtx_lock(&gate);
        directory_closed(&connection.client);
        mtx_unlock(&gate);
#ifdef FL_CORE_IMAGES
        if (volume_channel && connection.client.role == DIRECTORY_STORAGE) {
            struct fl_crypt_packet packet = {0};
            memcpy(packet.bytes, &connection.client.publisher, sizeof connection.client.publisher);
            long rc = volume_op(FL_VOLUME_CRYPT, FL_CRYPT_CLOSE, 0, &packet, sizeof packet);
            if (rc)
                volume_log("app-key-close", (int)rc, 1);
        }
#endif
    }
#endif
#ifdef FL_CORE_IMAGES
    // Only the owning connection can release the software device.
    unsigned wd_value = 0;
    wd_command(server, HG_WD_CLOSE, &wd_value);
    finish_sign(&sign);
    while (private_files) {
        mtx_lock(&volume_lock);
        retire_private(&private_files);
        mtx_unlock(&volume_lock);
    }
#endif
    pthread_mutex_lock(&wsfile_gate);
    ws_disconnect(&ws_locks, server);
    wsf_reap_locked();
    pthread_mutex_unlock(&wsfile_gate);
    futex_disconnect(server);
    fan_disconnect(server);
#ifdef FL_CORE_IMAGES
    mtx_lock(&vi_gate);
    vi_disconnect(server, 0);
    mtx_unlock(&vi_gate);
#endif
    zx_handle_close(server);
    return 0;
}
#ifdef FL_CORE_IMAGES
// A level signal on the private channel does not consume RPC messages.
// Wait for the opposite state after each transition, even during long I/O.
static int bundle_pressure_worker(void *unused) {
    (void)unused;
    zx_signals_t next = ZX_USER_SIGNAL_0;
    for (;;) {
        zx_signals_t seen = 0;
        if (zx_object_wait_one(volume_channel, next | ZX_CHANNEL_PEER_CLOSED,
                               ZX_TIME_INFINITE, &seen) || (seen & ZX_CHANNEL_PEER_CLOSED))
            return 0;
        if (!(seen & next))
            continue;
        mtx_lock(&gate);
        cache_pressure = next == ZX_USER_SIGNAL_0;
        next = cache_pressure ? ZX_USER_SIGNAL_1 : ZX_USER_SIGNAL_0;
        uint64_t before = cache_bytes;
        // Each batch unlinks up to 32 entries, strictly reducing cache_bytes
        // per evicted entry. Bound total batches per transition so concurrent
        // cache_touch insertions after gate unlock cannot keep this worker
        // spinning indefinitely.
        for (unsigned batch = 0; batch < (HUB_BUNDLE_LIMIT + 31) / 32 && cache_pressure && cache_trim_batch(); ++batch) {
            mtx_unlock(&gate);
            thrd_yield();
            mtx_lock(&gate);
        }
        uint64_t after = cache_bytes;
        mtx_unlock(&gate);
        char line[128];
        int n = snprintf(line, sizeof line, "FL_CACHE_PRESSURE low=%d before=%llu after=%llu\n",
                         cache_pressure, (unsigned long long)before, (unsigned long long)after);
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, (size_t)n);
    }
}
#endif

zx_handle_t hub_start(void) {
    if (mtx_init(&gate, mtx_plain) != thrd_success)
        return 0;
    if (mtx_init(&endpoint_gate, mtx_plain) != thrd_success) {
        mtx_destroy(&gate);
        return 0;
    }
    if (mtx_init(&reply_gate, mtx_plain) != thrd_success) {
        mtx_destroy(&endpoint_gate);
        mtx_destroy(&gate);
        return 0;
    }
    if (mtx_init(&fan_gate, mtx_plain) != thrd_success) {
        mtx_destroy(&reply_gate);
        mtx_destroy(&endpoint_gate);
        mtx_destroy(&gate);
        return 0;
    }
    if (mtx_init(&transit_gate, mtx_plain) != thrd_success) {
        mtx_destroy(&fan_gate);
        mtx_destroy(&reply_gate);
        mtx_destroy(&endpoint_gate);
        mtx_destroy(&gate);
        return 0;
    }
#ifdef FL_CORE_IMAGES
    thrd_t flush;
    if (volume_channel && cnd_init(&wb_ready) == thrd_success) {
        if (thrd_create(&flush, bundle_drain, NULL) == thrd_success) {
            thrd_detach(flush);
            wb_online = 1;
        } else
            cnd_destroy(&wb_ready);
    }
    thrd_t pressure;
    if (volume_channel && thrd_create(&pressure, bundle_pressure_worker, NULL) == thrd_success)
        thrd_detach(pressure);
    if (mtx_init(&ue_gate, mtx_plain) != thrd_success || vi_start() || gadget_start())
        return 0;
#endif
    registry_owner = 1;
    registry = hub_client();
    return registry;
}
zx_handle_t hub_client(void) {
    if (attached && !registry_owner)
        return hub_endpoint("fork", HUB_FORK);
    return hub_child(0, 0);
}
zx_handle_t hub_child(unsigned pid, unsigned generation) {
    if (!registry_owner)
        return 0;
    zx_handle_t s, registry;
    thrd_t t;
    if (zx_channel_create(0, &s, &registry))
        return 0;
    struct hub_connection *connection = calloc(1, sizeof *connection);
    if (connection) {
        connection->server = s;
        connection->client.pid = pid;
        connection->client.generation = generation;
    }
    if (!connection || thrd_create(&t, serve, connection) != thrd_success) {
        free(connection);
        zx_handle_close(s);
        zx_handle_close(registry);
        return 0;
    }
    thrd_detach(t);
    return registry;
}
void hub_attach(zx_handle_t h) {
    zx_handle_t old = atomic_exchange(&binder_client, 0);
    if (old)
        zx_handle_close(old);
    atomic_store(&binder_closed, 0);
#ifdef FL_CORE_IMAGES
    for (unsigned i = 0; i < BUNDLE_IO_LANES; ++i) {
        old = atomic_exchange(&bundle_io_clients[i], 0);
        if (old)
            zx_handle_close(old);
    }
#endif
    old = atomic_exchange(&metadata_client, 0);
    if (old)
        zx_handle_close(old);
    registry = h;
    attached = 1;
}
static zx_handle_t endpoint_call_ex(const char *name, int bind, zx_handle_t *control,
                                    struct peer_info *listener, int *rpc_err) {
    if (rpc_err)
        *rpc_err = 0;
    struct request req = {.bind = bind};
    if (!registry || !*name || strlen(name) >= sizeof slots[0].name) {
        if (rpc_err)
            *rpc_err = -EINVAL;
        return 0;
    }
    strcpy(req.path, name);
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    strcpy(req.peer.domain, guest_domain());
    zx_handle_t reply[2] = {0};
    struct endpoint_reply response;
    unsigned n = 0, bytes;
    unsigned expected = control ? sizeof response : sizeof response.txid;
    zx_channel_call_args_t call = {.wr_bytes = &req,
                                   .wr_num_bytes = sizeof req,
                                   .rd_bytes = &response,
                                   .rd_num_bytes = expected,
                                   .rd_handles = reply,
                                   .rd_num_handles = 2};
    int zrc = zx_channel_call(registry, 0, zx_deadline_after(2000000000), &call, &bytes, &n);
    if (zrc) {
        // zx_channel_call leaves the input message handles in caller on some
        // failures; none were passed, and reply is only filled on success.
        if (rpc_err)
            *rpc_err = zrc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
        if (n)
            zx_handle_close_many(reply, n);
        return 0;
    }
    if (bytes != expected || n != (control ? 2u : 1u)) {
        if (rpc_err)
            *rpc_err = -EIO;
        zx_handle_close_many(reply, n);
        return 0;
    }
    if (listener)
        *listener = response.peer;
    if (control)
        *control = reply[1];
    return reply[0];
}
static zx_handle_t endpoint_call(const char *name, int bind, zx_handle_t *control,
                                 struct peer_info *listener) {
    return endpoint_call_ex(name, bind, control, listener, NULL);
}
int hub_binder_reply(unsigned id, int lookup, zx_handle_t *out) {
    if (!id || !out)
        return -EINVAL;
    *out = 0;
    if (!registry)
        return -ENODEV;
    struct request req = {.bind = lookup ? HUB_BINDER_REPLY_LOOKUP : HUB_BINDER_REPLY, .ticket = id};
    zx_handle_t channel = binder_channel();
    struct binder_call quick = {.id = id, .lookup = !!lookup};
    struct binder_reply_result result = {0};
    zx_handle_t endpoint = 0;
    unsigned bytes = 0, count = 0;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &result, .rd_num_bytes = sizeof result,
                                   .rd_handles = &endpoint, .rd_num_handles = 1};
    if (channel) {
        call.wr_bytes = &quick;
        call.wr_num_bytes = sizeof quick;
    }
    int rc = zx_channel_call(channel ? channel : registry, 0, zx_deadline_after(10000000000LL),
                             &call, &bytes, &count);
    // Existing callers may still hold the channel. Retire it at detach,
    // never close the handle under another thread or replay a timed-out call.
    if (channel && rc == ZX_ERR_PEER_CLOSED)
        atomic_store(&binder_closed, 1);
    if (rc)
        return reply_errno(rc);
    if (bytes != sizeof result || count != !result.status || result.status > 0) {
        if (count)
            zx_handle_close(endpoint);
        return -EIO;
    }
    *out = endpoint;
    return result.status;
}
zx_handle_t hub_endpoint(const char *name, int bind) {
    if (bind == HUB_PARAMETER_LOOKUP)
        return hub_parameter_lookup(name, NULL);
    return endpoint_call(name, bind, NULL, NULL);
}
zx_handle_t hub_listener_attach(const char *name) {
    return endpoint_call_ex(name, HUB_LISTENER_ATTACH, NULL, NULL, NULL);
}
static void endpoint_lookup_fail_log(int bind, int zrc, unsigned bytes, unsigned n, int st) {
    static unsigned count;
    unsigned which = __atomic_add_fetch(&count, 1, __ATOMIC_RELAXED);
    if (which > 16)
        return;
    char line[112];
    int len = snprintf(line, sizeof line, "FL_%s_LU_FAIL zrc=%d bytes=%u n=%u st=%d\n",
                       bind == HUB_PARAMETER_LOOKUP ? "PARAM" : "DGRAM", zrc, bytes, n, st);
    if (len > 0)
        zx_debug_write(line, (size_t)len < sizeof line ? (size_t)len : sizeof line - 1);
}
static zx_handle_t endpoint_lookup(const char *name, int bind, int *rpc_err) {
    if (rpc_err)
        *rpc_err = 0;
    if (!registry || !name || !*name || strlen(name) >= sizeof slots[0].name) {
        if (rpc_err)
            *rpc_err = !registry ? -ENODEV : -EINVAL;
        return 0;
    }
    struct request req = {.bind = bind};
    strcpy(req.path, name);
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    strcpy(req.peer.domain, guest_domain());
    struct endpoint_lookup_reply response = {0};
    zx_handle_t reply = 0;
    unsigned n = 0, bytes = 0;
    zx_channel_call_args_t call = {.wr_bytes = &req,
                                   .wr_num_bytes = sizeof req,
                                   .rd_bytes = &response,
                                   .rd_num_bytes = sizeof response,
                                   .rd_handles = &reply,
                                   .rd_num_handles = 1};
    // zx_channel_call writes a kernel-assigned txid into the transmitted
    // message only; local req.txid stays 0 and must not be compared back.
    int zrc = zx_channel_call(registry, 0, zx_deadline_after(2000000000), &call, &bytes, &n);
    if (zrc) {
        if (reply)
            zx_handle_close(reply);
        if (rpc_err)
            *rpc_err = zrc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
        endpoint_lookup_fail_log(bind, zrc, bytes, n, response.status);
        return 0;
    }
    if (bytes != sizeof response || response.status > 0 ||
        n != (response.status == 0 ? 1u : 0u) || (!response.status && !reply)) {
        if (reply)
            zx_handle_close(reply);
        if (rpc_err)
            *rpc_err = -EIO;
        endpoint_lookup_fail_log(bind, zrc, bytes, n, response.status);
        return 0;
    }
    if (response.status) {
        if (reply)
            zx_handle_close(reply);
        if (rpc_err)
            *rpc_err = response.status;
        return 0;
    }
    return reply;
}
zx_handle_t hub_parameter_lookup(const char *name, int *rpc_err) {
    return endpoint_lookup(name, HUB_PARAMETER_LOOKUP, rpc_err);
}
zx_handle_t hub_datagram_endpoint(const char *name, int bind, int *rpc_err) {
    if (bind == 0)
        return endpoint_lookup(name, HUB_DATAGRAM_LOOKUP, rpc_err);
    return endpoint_call_ex(name, bind, NULL, NULL, rpc_err);
}

static int node_rpc(struct node_message *m, struct node_reply *r) {
    if (!registry || !m || !r)
        return -19; // ENODEV when hub is not attached
    m->req.bind = HUB_NODE_META;
    unsigned bytes = 0, handles = 0;
    zx_channel_call_args_t call = {.wr_bytes = m, .wr_num_bytes = sizeof *m,
                                   .rd_bytes = r, .rd_num_bytes = sizeof *r};
    zx_handle_t channel = m->op == HUB_NODE_STAT ? metadata_channel(m->req.path) : registry;
    int rc = zx_channel_call(channel, 0, zx_deadline_after(2000000000LL), &call, &bytes, &handles);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -110 : -5;
    return bytes == sizeof *r && !handles ? 0 : -5;
}

int hub_sock_bind(const char *path, unsigned perm, unsigned uid, unsigned gid, struct hub_sock_info *info) {
    if (!path)
        return -22;
    struct node_message m = {.op = HUB_NODE_BIND, .info = {perm, uid, gid, 0}};
    size_t n = strlen(path);
    if (n >= sizeof m.req.path)
        return -36;
    memcpy(m.req.path, path, n + 1);
    if (path[0] == '/')
        sock_initial_label_fill(path, m.label, &m.size);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    if (rc)
        return rc;
    if (!r.status && info)
        *info = r.info;
    return r.status;
}

int hub_sock_stat(const char *path, struct hub_sock_info *info) {
    if (!path || !info)
        return -22;
    struct node_message m = {.op = HUB_NODE_STAT};
    size_t n = strlen(path);
    if (n >= sizeof m.req.path)
        return -2;
    memcpy(m.req.path, path, n + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    if (rc)
        return rc;
    if (!r.status)
        *info = r.info;
    return r.status;
}

static int sock_node_simple(unsigned op, const char *path, unsigned mode, unsigned uid, unsigned gid) {
    if (!path)
        return -22;
    struct node_message m = {.op = op, .info = {mode, uid, gid, 0}};
    size_t n = strlen(path);
    if (n >= sizeof m.req.path)
        return -22;
    memcpy(m.req.path, path, n + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    return rc ? rc : r.status;
}

int hub_sock_chmod(const char *path, unsigned mode_perm) {
    return sock_node_simple(HUB_NODE_CHMOD, path, mode_perm, 0, 0);
}
int hub_sock_chown(const char *path, unsigned uid, unsigned gid) {
    return sock_node_simple(HUB_NODE_CHOWN, path, 0, uid, gid);
}
int hub_sock_unlink(const char *path) {
    return sock_node_simple(HUB_NODE_UNLINK, path, 0, 0, 0);
}

long hub_sock_label_set(const char *path, const void *value, size_t size, unsigned flags) {
    if (!path || size >= NODE_LABEL_CAP || (size && !value))
        return -22;
    struct node_message m = {.op = HUB_NODE_LABEL_SET, .size = (unsigned)size, .flags = flags};
    size_t n = strlen(path);
    if (n >= sizeof m.req.path || size > sizeof m.label)
        return -22;
    memcpy(m.req.path, path, n + 1);
    if (size)
        memcpy(m.label, value, size);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    return rc ? rc : r.status;
}

long hub_sock_label_get(const char *path, char label[NODE_LABEL_CAP]) {
    if (!path || !label)
        return -22;
    struct node_message m = {.op = HUB_NODE_LABEL_GET};
    size_t n = strlen(path);
    if (n >= sizeof m.req.path)
        return -2;
    memcpy(m.req.path, path, n + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    if (rc)
        return rc;
    if (r.status > 0)
        memcpy(label, r.label, (size_t)r.status <= sizeof r.label ? (size_t)r.status : sizeof r.label);
    return r.status;
}

long hub_sock_label_present(const char *path) {
    return sock_node_simple(HUB_NODE_LABEL_PRESENT, path, 0, 0, 0);
}

long hub_cg_label_set(unsigned tree, unsigned inode, const void *value, size_t size, unsigned flags) {
    if (size >= NODE_LABEL_CAP || (size && !value))
        return -22;
    struct node_message m = {.op = HUB_NODE_CG_LABEL_SET, .size = (unsigned)size,
                             .flags = flags, .a = tree, .b = inode};
    if (size)
        memcpy(m.label, value, size);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    return rc ? rc : r.status;
}

long hub_cg_label_get(unsigned tree, unsigned inode, char label[NODE_LABEL_CAP]) {
    if (!label)
        return -22;
    struct node_message m = {.op = HUB_NODE_CG_LABEL_GET, .a = tree, .b = inode};
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    if (rc)
        return rc;
    if (r.status > 0)
        memcpy(label, r.label, (size_t)r.status <= sizeof r.label ? (size_t)r.status : sizeof r.label);
    return r.status;
}

long hub_cg_label_present(unsigned tree, unsigned inode) {
    struct node_message m = {.op = HUB_NODE_CG_LABEL_PRESENT, .a = tree, .b = inode};
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    return rc ? rc : r.status;
}

long hub_sock_user_set(const char *path, const char *key, const void *value, size_t size, unsigned flags) {
    if (!path || !key || size > NODE_LABEL_CAP || (size && !value))
        return -22;
    struct node_message m = {.op = HUB_NODE_USER_SET, .size = (unsigned)size, .flags = flags};
    size_t pn = strlen(path), kn = strlen(key);
    if (pn >= sizeof m.req.path || kn >= sizeof m.key)
        return -22;
    memcpy(m.req.path, path, pn + 1);
    memcpy(m.key, key, kn + 1);
    if (size)
        memcpy(m.label, value, size);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    return rc ? rc : r.status;
}

long hub_sock_user_get(const char *path, const char *key, char value[NODE_LABEL_CAP]) {
    if (!path || !key || !value)
        return -22;
    struct node_message m = {.op = HUB_NODE_USER_GET};
    size_t pn = strlen(path), kn = strlen(key);
    if (pn >= sizeof m.req.path || kn >= sizeof m.key)
        return -22;
    memcpy(m.req.path, path, pn + 1);
    memcpy(m.key, key, kn + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    if (rc)
        return rc;
    if (r.status > 0)
        memcpy(value, r.label, (size_t)r.status <= sizeof r.label ? (size_t)r.status : sizeof r.label);
    return r.status;
}

static long sock_label_or_user_simple(unsigned op, const char *path, const char *key) {
    if (!path || (key && strlen(key) >= 256))
        return -22;
    struct node_message m = {.op = op};
    size_t pn = strlen(path);
    if (pn >= sizeof m.req.path)
        return -22;
    memcpy(m.req.path, path, pn + 1);
    if (key)
        memcpy(m.key, key, strlen(key) + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    return rc ? rc : r.status;
}

long hub_sock_user_remove(const char *path, const char *key) {
    return sock_label_or_user_simple(HUB_NODE_USER_REMOVE, path, key);
}
long hub_sock_label_remove(const char *path) {
    return sock_label_or_user_simple(HUB_NODE_LABEL_REMOVE, path, NULL);
}
long hub_sock_xattr_list(const char *path, char list[SOCK_LIST_CAP]) {
    if (!path || !list)
        return -22;
    struct node_message m = {.op = HUB_NODE_XATTR_LIST};
    size_t pn = strlen(path);
    if (pn >= sizeof m.req.path)
        return -22;
    memcpy(m.req.path, path, pn + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    if (rc)
        return rc;
    if (r.status > 0)
        memcpy(list, r.list, (size_t)r.status <= sizeof r.list ? (size_t)r.status : sizeof r.list);
    return r.status;
}

int hub_dev_meta_change(const char *path, const struct hub_dev_meta *base, int chmod, unsigned first, unsigned second) {
    if (!path || !base)
        return -22;
    struct node_message m = {.op = HUB_NODE_DEV_META_CHANGE, .chmod_flag = (unsigned)chmod};
    m.info = (struct hub_sock_info){0, first, second, 0};
    m.base = (struct hub_sock_info){base->mode, base->uid, base->gid, 0};
    size_t pn = strlen(path);
    if (pn >= sizeof m.req.path)
        return -22;
    memcpy(m.req.path, path, pn + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    return rc ? rc : r.status;
}

int hub_dev_meta_get(const char *path, struct hub_dev_meta *out) {
    if (!path || !out)
        return -22;
    struct node_message m = {.op = HUB_NODE_DEV_META_GET};
    size_t pn = strlen(path);
    if (pn >= sizeof m.req.path)
        return -2;
    memcpy(m.req.path, path, pn + 1);
    struct node_reply r = {0};
    int rc = node_rpc(&m, &r);
    if (rc)
        return rc;
    if (!r.status)
        *out = (struct hub_dev_meta){r.info.mode, r.info.uid, r.info.gid};
    return r.status;
}
zx_handle_t hub_spawn_connect(zx_handle_t *control) {
    return endpoint_call(HUB_APPSPAWN, 3, control, NULL);
}
zx_handle_t hub_unix_connect(const char *name, zx_handle_t *control) {
    if (!control)
        return 0;
    return endpoint_call(name, 3, control, NULL);
}
zx_handle_t hub_unix_connect_peer(const char *name, zx_handle_t *control, struct peer_info *server) {
    if (!control)
        return 0;
    return endpoint_call(name, 3, control, server);
}
zx_handle_t hub_tee_connect(zx_handle_t *control, struct peer_info *server) {
    if (!control || !server)
        return 0;
    return endpoint_call(HUB_TEE_SOCKET, 3, control, server);
}

void hub_publish(const char *name, zx_handle_t vmo) {
    if (!vmo || strlen(name) >= 110)
        return;
    mtx_lock(&endpoint_gate);
    for (unsigned i = 0; i < sizeof slots / sizeof *slots; i++)
        if (!slots[i].name[0]) {
            if (!zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &slots[i].sender)) {
                slots[i].type = 4;
                strcpy(slots[i].name, name);
            }
            break;
        }
    mtx_unlock(&endpoint_gate);
}
#endif // FL_HUB_FUTEX_HOST_TEST
