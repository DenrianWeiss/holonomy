// Linux 6.6 fs/eventpoll.c keys interests by (open file description, registered fd).
// The VMO is the shared epoll open description, guarded by a cross-process atomic
// lock. One Zircon one-shot observer (or one queued initial packet) exists per
// active record at a time; the shared port lets any process holding the epoll
// consume readiness and rearm from its own handles or local descriptors.
#include <stdlib.h>

#define EP_BIT_READ 0x1u
#define EP_BIT_ERR 0x8u
#define EP_BIT_HUP 0x10u
#define EP_BIT_EXCLUSIVE 0x10000000u
#define EP_BIT_WAKEUP 0x20000000u
#define EP_BIT_ONESHOT 0x40000000u
#define EP_BIT_ET 0x80000000u
#define EP_BIT_PRIVATE 0xf0000000u
#define EP_EXCLUSIVE_OK_BITS 0xb000001du
#define EP_ERR_HUP (EP_BIT_ERR | EP_BIT_HUP)

enum ep_errno {
    EP_EPERM = 1,
    EP_ENOENT = 2,
    EP_EINTR = 4,
    EP_EIO = 5,
    EP_EBADF = 9,
    EP_EAGAIN = 11,
    EP_ENOMEM = 12,
    EP_EFAULT = 14,
    EP_EEXIST = 17,
    EP_EINVAL = 22,
    EP_ENOSYS = 38,
    EP_EOPNOTSUPP = 95,
};

#define EPOLL_SHARED_MAGIC 0x464c4551u
#define EP_MAX_NESTS 4

struct epoll_record {
    uint64_t data;
    zx_koid_t source_koid;
    uint64_t source_signals[6];
    uint64_t source_koid_tag;
    _Atomic unsigned generation;
    unsigned registered, mask;
    _Atomic unsigned armed;
    _Atomic uint64_t arm_owner;
    unsigned disabled, edge, socket;
};

struct epoll_shared {
    atomic_uint busy;
    _Atomic unsigned revision, next_generation;
    unsigned magic, high;
    atomic_uint exported, retry;
    zx_time_t next_check;
    unsigned sleeping;
    atomic_uint diagnostic;
    uint64_t probes, repairs;
    _Atomic uint64_t waits, deliveries, retry_slices;
    _Atomic zx_time_t last_return;
    struct epoll_record records[MAXFD];
};

struct interest {
    struct interest *next;
    int owner, target, registered;
    unsigned slot, generation, pinned, block_ref, mask, edge;
    uint64_t token, data;
    zx_handle_t port;
    struct fl_poll_source source;
};

static struct interest *interests;
static uint64_t epoll_waiter_id;
static unsigned epoll_missing_claims;

struct epoll_event_entry {
    struct epoll_event_entry *next;
    struct epoll_shared *s;
    unsigned desc;
    uint64_t proc_id;
    zx_handle_t event;
    zx_koid_t koid;
};
static struct epoll_event_entry *epoll_event_entries;
static unsigned epoll_sync_depth;

static int epoll_lookup_source(int target, struct fl_poll_source *source,
                               zx_koid_t *koid, int *koid_valid);
static void epoll_sync_for_handle(zx_handle_t handle);

static uint64_t epoll_owner_id(void) {
    if (!epoll_waiter_id) {
        zx_cprng_draw(&epoll_waiter_id, sizeof epoll_waiter_id);
        if (!epoll_waiter_id)
            epoll_waiter_id = 1;
    }
    return epoll_waiter_id;
}

static int epoll_lock(struct epoll_shared *s) {
    if (!atomic_exchange_explicit(&s->busy, 1, memory_order_acquire))
        return 0;
    zx_time_t until = zx_clock_get_monotonic() + 1000000000;
    do {
        zx_nanosleep(zx_clock_get_monotonic() + 50000);
        if (!atomic_exchange_explicit(&s->busy, 1, memory_order_acquire))
            return 0;
    } while (zx_clock_get_monotonic() < until);
    return -EP_EAGAIN;
}

static void epoll_unlock(struct epoll_shared *s) {
    atomic_store_explicit(&s->busy, 0, memory_order_release);
}

static struct epoll_shared *epoll_state(int owner) {
    if (owner < 0 || owner >= MAXFD)
        return NULL;
    return handles[description(owner)].epoll;
}

static struct epoll_event_entry *epoll_event_entry_get(int fd, int create) {
    if (fd < 0 || fd >= MAXFD)
        return NULL;
    unsigned desc = description(fd);
    struct epoll_shared *s = epoll_state((int)desc);
    if (!s)
        return NULL;
    uint64_t proc_id = epoll_owner_id();
    for (struct epoll_event_entry *e = epoll_event_entries; e; e = e->next)
        if (e->proc_id == proc_id && e->desc == desc)
            return e->s == s ? e : NULL;
    if (!create)
        return NULL;
    zx_handle_t event = 0;
    if (zx_event_create(0, &event))
        return NULL;
    struct epoll_event_entry *e = calloc(1, sizeof *e);
    if (!e) {
        zx_handle_close(event);
        return NULL;
    }
    zx_info_handle_basic_t info;
    if (zx_object_get_info(event, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
        zx_handle_close(event);
        free(e);
        return NULL;
    }
    e->s = s;
    e->desc = desc;
    e->proc_id = proc_id;
    e->event = event;
    e->koid = info.koid;
    e->next = epoll_event_entries;
    epoll_event_entries = e;
    return e;
}

static void epoll_event_release(struct epoll_shared *s) {
    uint64_t proc_id = epoll_owner_id();
    struct epoll_event_entry **link = &epoll_event_entries;
    while (*link) {
        struct epoll_event_entry *e = *link;
        if (e->proc_id == proc_id && e->s == s) {
            *link = e->next;
            zx_handle_close(e->event);
            free(e);
        } else {
            link = &e->next;
        }
    }
}

static int epoll_map(unsigned fd, zx_handle_t vmo) {
    if (fd >= MAXFD || handles[fd].epoll || !vmo)
        return -EP_EINVAL;
    uint64_t size = 0, page_size = zx_system_get_page_size();
    uint64_t capacity = page_size ? (sizeof(struct epoll_shared) + page_size - 1) / page_size * page_size
                                  : sizeof(struct epoll_shared);
    if (zx_vmo_get_size(vmo, &size) || size < sizeof(struct epoll_shared) || size > capacity)
        return -EP_EINVAL;
    uintptr_t address = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0, size, &address))
        return -EP_ENOMEM;
    struct epoll_shared *s = (void *)address;
    if (s->magic != EPOLL_SHARED_MAGIC || s->high > MAXFD) {
        zx_vmar_unmap(zx_vmar_root_self(), address, size);
        return -EP_EINVAL;
    }
    handles[fd].epoll = s;
    handles[fd].epoll_vmo = vmo;
    handles[fd].counter = UINT64_MAX;
    return 0;
}

static int epoll_create_state(unsigned fd) {
    if (fd >= MAXFD)
        return -EP_EINVAL;
    zx_handle_t vmo = 0;
    if (zx_vmo_create(sizeof(struct epoll_shared), 0, &vmo))
        return -EP_ENOMEM;
    uintptr_t address = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0,
                    sizeof(struct epoll_shared), &address)) {
        zx_handle_close(vmo);
        return -EP_ENOMEM;
    }
    struct epoll_shared *s = (void *)address;
    // A fresh Zircon VMO is demand-zero. Touching the entire 32768-record
    // reservation here commits several MiB per epoll even for a single fd.
    s->magic = EPOLL_SHARED_MAGIC;
    handles[fd].epoll = s;
    handles[fd].epoll_vmo = vmo;
    handles[fd].counter = UINT64_MAX;
    return 0;
}

static struct interest **interest_owner_slot(int owner, unsigned slot) {
    owner = description(owner);
    struct interest **link = &interests;
    while (*link) {
        struct interest *w = *link;
        if (w->owner == owner && w->slot == slot)
            break;
        link = &w->next;
    }
    return link;
}

static struct interest **watch_slot(int ep, int registered, int target) {
    ep = description(ep);
    struct interest **slot = &interests;
    while (*slot) {
        struct interest *w = *slot;
        if (w->owner == ep && w->registered == registered && w->target >= 0 && target >= 0 &&
            description(w->target) == description(target))
            break;
        slot = &w->next;
    }
    return slot;
}

static struct interest **interest_slot(int ep, int target) {
    return watch_slot(ep, target, target);
}

static void block_epoll_ref_put(void) {
    if (block_monitor_refs && !--block_monitor_refs)
        block_monitor_release();
}

static void free_interest(struct interest *w) {
    if (w->token) {
        if (w->port)
            zx_port_cancel(w->port, w->source.handle, w->token);
        w->token = 0;
    }
    if (w->source.socket) {
        fl_poll_unsubscribe(&w->source);
        if (w->source.handle)
            zx_handle_close(w->source.handle);
    } else if (w->pinned && w->source.handle) {
        zx_handle_close(w->source.handle);
    }
    w->source.handle = 0;
    if (w->block_ref)
        block_epoll_ref_put();
    free(w);
}

static void drop_interest(struct interest *w) {
    struct epoll_shared *s = epoll_state(w->owner);
    if (w->token && s && w->slot < MAXFD) {
        struct epoll_record *r = &s->records[w->slot];
        if (atomic_load(&r->generation) == w->generation &&
            atomic_load(&r->arm_owner) == epoll_owner_id()) {
            atomic_store(&r->arm_owner, 0);
            atomic_store(&r->armed, 0);
            atomic_store(&s->retry, 1);
        }
    }
    free_interest(w);
}

static void remove_interest(struct interest **slot) {
    struct interest *old = *slot;
    if (!old)
        return;
    *slot = old->next;
    drop_interest(old);
}

// Runs after release_description in close_fd. Only the last surviving local
// alias still holds handles[fd].epoll/epoll_vmo here; aliases promoted to leader
// took ownership and left NULL behind, so dup never double-unmaps or closes.
static void epoll_release(int fd) {
    if (fd < 0 || fd >= MAXFD)
        return;
    struct epoll_shared *s = handles[fd].epoll;
    if (!s)
        return;
    epoll_event_release(s);
    struct interest **link = &interests;
    while (*link) {
        struct interest *w = *link;
        if (w->owner == fd)
            remove_interest(link);
        else
            link = &w->next;
    }
    zx_handle_t vmo = handles[fd].epoll_vmo;
    uint64_t size = sizeof(struct epoll_shared);
    if (vmo) {
        uint64_t actual = 0;
        if (!zx_vmo_get_size(vmo, &actual) && actual >= sizeof(struct epoll_shared))
            size = actual;
        (void)zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)s, size);
        (void)hub_watch_drop(vmo);
        zx_handle_close(vmo);
    }
    handles[fd].epoll = NULL;
    handles[fd].epoll_vmo = 0;
    handles[fd].counter = 0;
}

static int poll_alias(int fd) {
    if ((unsigned)fd >= MAXFD || !owner[fd])
        return -1;
    if (description(fd) != (unsigned)fd)
        return (int)description(fd);
    FOR_OPEN_FD(int, other, 0)
        if (other != fd && owner[other] == owner[fd])
            return other;
    return -1;
}

static void forget_interests(int fd) {
    if ((unsigned)fd >= MAXFD)
        return;
    int monitor = handles[fd].file == &block_node;
    if (handles[fd].file == &event_node || handles[fd].file == &fan_node || monitor)
        wake_event_sleepers(fd, -1);
    if (monitor)
        block_epoll_ref_put();
    int epoll_closing = handles[fd].file == &epoll_node;
    int alias = poll_alias(fd);
    struct interest **slot = &interests;
    while (*slot) {
        struct interest *w = *slot;
        if (epoll_closing && w->owner == (int)fd) {
            if (alias >= 0) {
                w->owner = alias;
                w->port = handles[alias].port;
                slot = &w->next;
            } else {
                remove_interest(slot);
            }
            continue;
        }
        if (w->target == fd) {
            if (alias >= 0)
                w->target = alias;
            else {
                // A private epoll must release its pinned observer on final
                // local close. After export another process may own the fd.
                struct epoll_shared *s = epoll_state(w->owner);
                if (s && !atomic_load(&s->exported) && !epoll_lock(s)) {
                    unsigned index = w->slot, generation = w->generation;
                    zx_handle_t vmo = handles[w->owner].epoll_vmo;
                    struct epoll_record *r = &s->records[index];
                    if (atomic_load(&r->generation) == generation) {
                        atomic_store(&r->generation, 0);
                        atomic_fetch_add(&s->revision, 1);
                    }
                    remove_interest(slot);
                    epoll_unlock(s);
                    (void)hub_watch_remove(vmo, index, generation);
                    continue;
                }
                w->target = -1;
            }
        }
        slot = &w->next;
    }
}

static zx_signals_t interest_mask(const struct interest *w) {
    if (w->source.socket)
        return ZX_USER_SIGNAL_0;
    if (!w->source.handle || !(w->mask & ~EP_BIT_PRIVATE))
        return 0;
    return fl_poll_signals(&w->source, w->mask);
}

static unsigned sample_interest(struct interest *w, zx_signals_t *signals);
static int arm_interest_locked(struct interest *w, int edge) {
    struct epoll_shared *s = epoll_state(w->owner);
    if (!s || w->slot >= MAXFD)
        return -EP_EIO;
    struct epoll_record *r = &s->records[w->slot];
    if (atomic_load(&r->generation) != w->generation || r->disabled || atomic_load(&r->armed))
        return 0;
    if (!w->source.socket && w->source.handle)
        epoll_sync_for_handle(w->source.handle);
    zx_signals_t signals = interest_mask(w);
    if (!signals || !w->source.handle || !w->port)
        return 0;
    uint64_t token = (uint64_t)w->generation << 32 | (w->slot + 1);
    if (zx_object_wait_async(w->source.handle, w->port, token, signals,
                             edge ? ZX_WAIT_ASYNC_EDGE : 0)) {
        if (!edge && sample_interest(w, NULL)) {
            zx_port_packet_t pkt = {0};
            pkt.key = token;
            pkt.type = ZX_PKT_TYPE_USER;
            if (!zx_port_queue(w->port, &pkt)) {
                w->token = 0;
                atomic_store(&r->arm_owner, 0);
                atomic_store(&r->armed, 1);
                return 0;
            }
        }
        atomic_store(&s->retry, 1);
        return -EP_EIO;
    }
    w->token = token;
    atomic_store(&r->arm_owner, epoll_owner_id());
    atomic_store(&r->armed, 1);
    return 0;
}

static unsigned sample_interest(struct interest *w, zx_signals_t *signals) {
    if (signals)
        *signals = 0;
    if (w->source.socket)
        return (fl_poll_sample(&w->source) & ~FL_POLL_NVAL) & (w->mask | EP_ERR_HUP);
    if (w->source.handle)
        epoll_sync_for_handle(w->source.handle);
    zx_signals_t mask = interest_mask(w);
    if (!mask || !w->source.handle)
        return 0;
    zx_signals_t seen = 0;
    int status = zx_object_wait_one(w->source.handle, mask, 0, &seen);
    if (status && status != ZX_ERR_TIMED_OUT)
        return 0;
    if (signals)
        *signals = seen;
    return fl_poll_ready(&w->source, w->mask, seen) & (w->mask | EP_ERR_HUP);
}

static int epoll_inner_ready(struct epoll_shared *s, unsigned desc) {
    for (struct interest *w = interests; w; w = w->next) {
        if (w->owner != (int)desc || w->slot >= s->high)
            continue;
        struct epoll_record *r = &s->records[w->slot];
        if (atomic_load(&r->generation) != w->generation || r->disabled)
            continue;
        if (sample_interest(w, NULL))
            return 1;
    }
    return 0;
}

// Nested epolls share a level-triggered event per (process, inner epoll). Keep
// it asserted iff the inner epoll currently samples at least one ready source.
static void epoll_sync_for_handle(zx_handle_t handle) {
    if (!handle || !epoll_event_entries || epoll_sync_depth >= 16)
        return;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(handle, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return;
    uint64_t proc_id = epoll_owner_id();
    for (struct epoll_event_entry *e = epoll_event_entries; e; e = e->next) {
        if (e->proc_id != proc_id || e->koid != info.koid)
            continue;
        ++epoll_sync_depth;
        int ready = epoll_inner_ready(e->s, e->desc);
        --epoll_sync_depth;
        zx_object_signal(e->event, ready ? 0 : ZX_USER_SIGNAL_0, ready ? ZX_USER_SIGNAL_0 : 0);
        return;
    }
}

// After an empty probe, use a one-shot level wait even for EPOLLET.
// A producer can signal between the probe and wait_async. EDGE would
// ignore that transition forever. After delivery we still rearm EDGE.
// On first insertion a ready source gets exactly one queued initial packet.
static void initial_arm_locked(struct interest *w) {
    struct epoll_shared *s = epoll_state(w->owner);
    if (!s || w->slot >= MAXFD)
        return;
    struct epoll_record *r = &s->records[w->slot];
    if (atomic_load(&r->generation) != w->generation || r->disabled || atomic_load(&r->armed))
        return;
    unsigned ready = sample_interest(w, NULL);
    if (ready) {
        zx_port_packet_t pkt = {0};
        pkt.key = (uint64_t)w->generation << 32 | (w->slot + 1);
        pkt.type = ZX_PKT_TYPE_USER;
        if (!zx_port_queue(w->port, &pkt)) {
            w->token = 0;
            atomic_store(&r->arm_owner, 0);
            atomic_store(&r->armed, 1);
            return;
        }
    }
    (void)arm_interest_locked(w, 0);
}

static int source_identity(struct fl_poll_source *source, zx_koid_t *koid) {
    if (source->socket) {
        *koid = (1ULL << 63) | (uintptr_t)source->socket;
        return 0;
    }
    zx_info_handle_basic_t info;
    if (!source->handle ||
        zx_object_get_info(source->handle, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -EP_EOPNOTSUPP;
    *koid = info.koid;
    return 0;
}

static int pin_source(int target, struct fl_poll_source *source) {
    (void)target;
    if (!source->handle)
        return -EP_EBADF;
    zx_handle_t pin = 0;
    int rc = zx_handle_duplicate(source->handle, ZX_RIGHT_SAME_RIGHTS, &pin);
    if (rc == ZX_ERR_ACCESS_DENIED)
        return 0; // Borrowed handle without DUPLICATE; never closed by interest.
    if (rc)
        return -EP_ENOMEM;
    source->handle = pin;
    return 1;
}

static void save_source(struct epoll_record *r, const struct fl_poll_source *s, zx_koid_t koid) {
    r->source_koid = koid;
    r->source_signals[0] = s->read;
    r->source_signals[1] = s->write;
    r->source_signals[2] = s->hangup;
    r->source_signals[3] = s->error;
    r->source_signals[4] = s->priority;
    r->source_signals[5] = s->read_hangup;
    r->socket = !!s->socket;
}

static void restore_source(struct epoll_record *r, struct fl_poll_source *s, zx_handle_t handle) {
    *s = (struct fl_poll_source){.handle = handle,
        .read = r->source_signals[0], .write = r->source_signals[1],
        .hangup = r->source_signals[2], .error = r->source_signals[3],
        .priority = r->source_signals[4], .read_hangup = r->source_signals[5]};
}

static int local_source_target(int owner, struct epoll_record *r) {
    (void)owner;
    unsigned fd = r->registered;
    if (fd >= MAXFD || (!by_fd(fd) && !installed_linux_fd(fd) && !handles[fd].watch))
        return -1;
    struct fl_pollfd p = {(int)fd, 1, 0};
    struct fl_poll_source source = {0};
    if (by_fd((int)fd) == &epoll_node) {
        zx_koid_t nk = 0;
        int nkv = 0;
        if (epoll_lookup_source((int)fd, &source, &nk, &nkv) || !nkv)
            return -1;
    } else if (poll_lookup(&p, &source)) {
        return -1;
    }
    if (r->socket)
        return source.socket ? (int)fd : -1;
    if (!source.handle || source.socket)
        return -1;
    zx_koid_t koid = 0;
    if (source_identity(&source, &koid) || koid != r->source_koid)
        return -1;
    return (int)fd;
}

static struct interest *materialize_local_locked(int owner, struct epoll_shared *s, unsigned slot) {
    struct epoll_record *r = &s->records[slot];
    unsigned generation = atomic_load(&r->generation);
    if (!generation)
        return NULL;
    struct interest **link = interest_owner_slot(owner, slot);
    struct interest *w = *link;
    if (w && w->generation == generation && (w->source.socket || w->source.handle)) {
        w->mask = r->mask;
        w->data = r->data;
        w->edge = r->edge;
        return w;
    }
    if (w)
        remove_interest(link);

    w = calloc(1, sizeof *w);
    if (!w)
        return NULL;
    w->owner = description(owner);
    w->slot = slot;
    w->generation = generation;
    w->registered = (int)r->registered;
    w->mask = r->mask;
    w->data = r->data;
    w->edge = r->edge;
    w->port = handles[w->owner].port;

    int fd = local_source_target(w->owner, r);
    if (fd >= 0) {
        w->target = fd;
        if (r->socket) {
            struct fl_pollfd p = {fd, 1, 0};
            struct fl_poll_source src = {0};
            if (!poll_lookup(&p, &src) && src.socket) {
                w->source = src;
                w->source.interest = 0;
                if (!fl_poll_subscribe(&w->source, w->mask)) {
                    w->next = interests;
                    interests = w;
                    return w;
                }
            }
            free(w);
            return NULL;
        }
        struct fl_pollfd p = {fd, 1, 0};
        struct fl_poll_source src = {0};
        int plrc;
        if (by_fd(fd) == &epoll_node) {
            zx_koid_t nk = 0;
            int nkv = 0;
            plrc = epoll_lookup_source(fd, &src, &nk, &nkv);
        } else {
            plrc = poll_lookup(&p, &src);
        }
        if (!plrc && src.handle) {
            zx_handle_t handle = src.handle;
            restore_source(r, &w->source, handle);
            int pinned = pin_source(fd, &w->source);
            if (pinned >= 0 && w->source.handle) {
                w->pinned = (unsigned)pinned;
                if (by_fd(fd) == &block_node) {
                    w->block_ref = 1;
                    ++block_monitor_refs;
                }
                w->next = interests;
                interests = w;
                return w;
            }
        }
        free(w);
        return NULL;
    }
    free(w);
    return NULL;
}

static int epoll_owner_has_nested(int owner) {
    if (!epoll_event_entries)
        return 0;
    owner = description(owner);
    for (struct interest *w = interests; w; w = w->next)
        if (w->owner == owner && w->target >= 0 && by_fd(w->target) == &epoll_node)
            return 1;
    return 0;
}

// Re-evaluate local inner readiness, refresh the inner event signal (which
// wakes any armed level wait_async observers on outer ports), and re-arm
// unarmed nested interests via the initial-packet path.
static void epoll_pump_nested(int owner) {
    owner = description(owner);
    struct epoll_shared *s = epoll_state(owner);
    if (!s || epoll_lock(s))
        return;
    for (unsigned i = 0; i < s->high; ++i) {
        struct epoll_record *r = &s->records[i];
        if (!atomic_load(&r->generation) || r->disabled)
            continue;
        struct interest *w = materialize_local_locked(owner, s, i);
        if (!w)
            continue;
        if (w->source.handle)
            epoll_sync_for_handle(w->source.handle);
        if (!atomic_load(&r->armed))
            initial_arm_locked(w);
    }
    epoll_unlock(s);
}

static struct interest *materialize_handle_locked(int owner, struct epoll_shared *s,
                                                  unsigned slot, zx_handle_t handle) {
    struct epoll_record *r = &s->records[slot];
    struct interest *w = calloc(1, sizeof *w);
    if (!w)
        return NULL;
    w->owner = description(owner);
    w->slot = slot;
    w->generation = atomic_load(&r->generation);
    w->registered = (int)r->registered;
    w->mask = r->mask;
    w->data = r->data;
    w->edge = r->edge;
    w->target = -1;
    w->pinned = 1;
    w->port = handles[w->owner].port;
    restore_source(r, &w->source, handle);
    w->next = interests;
    interests = w;
    return w;
}

// Refresh never fails a syscall or fork because a hub entry is absent, a source
// is local-only (socket watch, monitor event), or a peer removed a stale entry.
static int epoll_refresh(int owner) {
    owner = description(owner);
    struct epoll_shared *s = epoll_state(owner);
    if (!s || (handles[owner].counter == atomic_load(&s->revision) && !epoll_missing_claims))
        return 0;
    if (epoll_lock(s))
        return 0;
    unsigned high = s->high;
    for (unsigned i = 0; i < high; ++i) {
        struct epoll_record *r = &s->records[i];
        if (!atomic_load(&r->generation)) {
            struct interest **link = interest_owner_slot(owner, i);
            if (*link)
                remove_interest(link);
        } else {
            (void)materialize_local_locked(owner, s, i);
        }
    }
    handles[owner].counter = atomic_load(&s->revision);
    epoll_unlock(s);

    unsigned missing = 0;
    for (unsigned i = 0; i < high; ++i) {
        unsigned generation = 0;
        if (epoll_lock(s))
            return 0;
        struct epoll_record *r = &s->records[i];
        if (atomic_load(&r->generation) && !r->socket && !*interest_owner_slot(owner, i))
            generation = atomic_load(&r->generation);
        epoll_unlock(s);
        if (!generation)
            continue;
        zx_handle_t source = 0;
        int rc = hub_watch_claim(handles[owner].epoll_vmo, i, generation, &source);
        if (rc || !source) {
            if (source)
                zx_handle_close(source);
            continue;
        }
        int installed = 0;
        if (!epoll_lock(s)) {
            r = &s->records[i];
            if (atomic_load(&r->generation) == generation && !r->socket &&
                !*interest_owner_slot(owner, i) && materialize_handle_locked(owner, s, i, source))
                installed = 1;
            epoll_unlock(s);
        }
        if (!installed)
            zx_handle_close(source);
    }
    if (!epoll_lock(s)) {
        for (unsigned i = 0; i < high && i < s->high; ++i)
            if (atomic_load(&s->records[i].generation) && !s->records[i].socket &&
                !*interest_owner_slot(owner, i))
                missing++;
        epoll_unlock(s);
    }
    epoll_missing_claims = missing;
    return 0;
}

// Linux ep_send_events and Starnix recheck_list defer level-triggered
// rechecks until the batch has been drained. A single pass over local
// interests handles only disarmed sources. No slot-to-list lookup per fd.
static int epoll_resume(int owner) {
    owner = description(owner);
    struct epoll_shared *s = epoll_state(owner);
    if (!s)
        return -EP_EBADF;
    if (!atomic_load(&s->retry))
        return 0;
    if (epoll_lock(s))
        return -EP_EAGAIN;
    atomic_store(&s->retry, 0);
    if (atomic_load(&s->exported)) {
        // Another process may have no local copy of the disarmed source.
        // Leave the request visible until the holder can resume it.
        for (unsigned i = 0; i < s->high; ++i) {
            struct epoll_record *r = &s->records[i];
            if (!atomic_load(&r->generation) || r->disabled || atomic_load(&r->armed))
                continue;
            struct interest *w = materialize_local_locked(owner, s, i);
            if (!w)
                atomic_store(&s->retry, 1);
            else if (r->edge)
                initial_arm_locked(w);
            else
                (void)arm_interest_locked(w, 0);
        }
        epoll_unlock(s);
        return 0;
    }
    for (struct interest *w = interests; w; w = w->next) {
        if (w->owner != owner || w->slot >= s->high)
            continue;
        struct epoll_record *r = &s->records[w->slot];
        if (atomic_load(&r->generation) != w->generation || r->disabled ||
            atomic_load(&r->armed))
            continue;
        if (r->edge)
            initial_arm_locked(w);
        else
            (void)arm_interest_locked(w, 0);
    }
    epoll_unlock(s);
    return 0;
}

static int publishable_interest(const struct interest *w) {
    if (!w->source.handle || w->source.socket)
        return -EP_EOPNOTSUPP;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(w->source.handle, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        (info.type != ZX_OBJ_TYPE_EVENT && info.type != ZX_OBJ_TYPE_SOCKET &&
         info.type != ZX_OBJ_TYPE_TIMER && info.type != ZX_OBJ_TYPE_PROCESS &&
         info.type != ZX_OBJ_TYPE_CHANNEL))
        return -EP_EOPNOTSUPP;
    zx_handle_t copy = 0;
    if (zx_handle_duplicate(w->source.handle, ZX_RIGHT_SAME_RIGHTS, &copy))
        return -EP_EOPNOTSUPP;
    zx_handle_close(copy);
    return 0;
}

static int publish_interest(int owner, struct interest *w) {
    if (publishable_interest(w))
        return -EP_EOPNOTSUPP;
    struct epoll_shared *s = epoll_state(owner);
    if (!s)
        return -EP_EBADF;
    return hub_watch_publish(handles[description(owner)].epoll_vmo, w->slot,
                             w->generation, w->source.handle);
}

// Publish what hub transport supports (handle-backed sources) and skip local
// socket subscriptions. Peers rebuild the rest from local fds via records.
static int epoll_publish_all(int owner) {
    owner = description(owner);
    struct epoll_shared *s = epoll_state(owner);
    if (!s)
        return -EP_EBADF;
    atomic_store(&s->exported, 1);
    (void)epoll_refresh(owner);
    if (epoll_lock(s))
        return 0;
    unsigned high = s->high;
    struct {
        unsigned slot, generation;
        zx_handle_t handle;
    } *items = calloc(high ? high : 1, sizeof *items);
    unsigned count = 0;
    if (items) {
        for (unsigned i = 0; i < high; ++i) {
            struct epoll_record *r = &s->records[i];
            if (!atomic_load(&r->generation))
                continue;
            struct interest *w = materialize_local_locked(owner, s, i);
            if (!w || publishable_interest(w))
                continue;
            zx_handle_t copy = 0;
            if (!zx_handle_duplicate(w->source.handle, ZX_RIGHT_SAME_RIGHTS, &copy)) {
                items[count].slot = i;
                items[count].generation = atomic_load(&r->generation);
                items[count].handle = copy;
                ++count;
            }
        }
    }
    epoll_unlock(s);
    for (unsigned i = 0; i < count; ++i) {
        (void)hub_watch_publish(handles[owner].epoll_vmo, items[i].slot,
                                items[i].generation, items[i].handle);
        zx_handle_close(items[i].handle);
    }
    free(items);
    return 0;
}

static int epoll_prepare_export(int owner) {
    return epoll_publish_all(owner);
}

static int epoll_prepare_snapshot(int owner) {
    return epoll_publish_all(owner);
}

static int epoll_reaches(unsigned from, unsigned goal, unsigned *seen, int nseen) {
    if (from == goal)
        return 1;
    if (nseen >= 64)
        return 0;
    seen[nseen++] = from;
    for (struct interest *w = interests; w; w = w->next) {
        if (w->owner != (int)from || w->target < 0 || by_fd(w->target) != &epoll_node)
            continue;
        unsigned v = description(w->target), dup = 0;
        for (int i = 0; i < nseen; ++i)
            if (seen[i] == v)
                dup = 1;
        if (!dup && epoll_reaches(v, goal, seen, nseen))
            return 1;
    }
    return 0;
}

// Longest chain of epoll nodes (inclusive of u) in the graph plus the
// hypothetical edge extra_from -> extra_target, capped at EP_MAX_NESTS + 1.
static int epoll_chain_nodes(unsigned u, int extra_from, int extra_target,
                             unsigned *path, int depth) {
    path[depth] = u;
    int best = depth + 1;
    if (best > EP_MAX_NESTS)
        return best;
    for (struct interest *w = interests; w; w = w->next) {
        if (w->owner != (int)u || w->target < 0 || by_fd(w->target) != &epoll_node)
            continue;
        unsigned v = description(w->target), dup = 0;
        for (int i = 0; i <= depth; ++i)
            if (path[i] == v)
                dup = 1;
        if (dup)
            continue;
        int c = epoll_chain_nodes(v, extra_from, extra_target, path, depth + 1);
        if (c > best)
            best = c;
        if (best > EP_MAX_NESTS)
            return best;
    }
    if (extra_target >= 0 && (int)u == extra_from) {
        unsigned v = (unsigned)extra_target, dup = 0;
        for (int i = 0; i <= depth; ++i)
            if (path[i] == v)
                dup = 1;
        if (!dup) {
            int c = epoll_chain_nodes(v, extra_from, extra_target, path, depth + 1);
            if (c > best)
                best = c;
        }
    }
    return best;
}

static int epoll_nest_rejected(int owner, int target) {
    unsigned seen[64], path[EP_MAX_NESTS + 2];
    unsigned td = description(target);
    if (epoll_reaches(td, (unsigned)owner, seen, 0))
        return 1;
    if (epoll_chain_nodes((unsigned)owner, owner, (int)td, path, 0) > EP_MAX_NESTS)
        return 1;
    for (struct interest *w = interests; w; w = w->next) {
        if (w->target < 0 || by_fd(w->target) != &epoll_node)
            continue;
        if (epoll_chain_nodes((unsigned)w->owner, owner, (int)td, path, 0) > EP_MAX_NESTS)
            return 1;
    }
    return 0;
}

// Linux EPERM set: target must support poll through a real readiness source
// (Zircon handle or liblinux socket watch). Eventpoll has .poll on Linux, so
// nested epoll is admitted via its level-triggered readiness event. Regular
// files, directories, and always-ready pseudo streams have no wait handle and
// still return EPERM.
static int epoll_lookup_source(int target, struct fl_poll_source *source,
                               zx_koid_t *koid, int *koid_valid) {
    if (by_fd(target) == &epoll_node) {
        int desc = description(target);
        if (desc < 0 || desc >= MAXFD || !epoll_state(desc) || !handles[desc].port)
            return -EP_EPERM;
        struct epoll_event_entry *e = epoll_event_entry_get(target, 1);
        if (!e)
            return -EP_EPERM;
        epoll_sync_for_handle(e->event);
        *source = (struct fl_poll_source){.handle = e->event, .read = ZX_USER_SIGNAL_0};
        *koid_valid = 0;
        *koid = 0;
        if (source_identity(source, koid))
            return -EP_EPERM;
        *koid_valid = 1;
        return 0;
    }
    struct fl_pollfd p = {target, 1, 0};
    struct fl_poll_source src = {0};
    int rc = poll_lookup(&p, &src);
    *koid_valid = 0;
    *koid = 0;
    if (!rc && (src.socket || src.handle)) {
        *source = src;
        if (!source_identity(&src, koid))
            *koid_valid = 1;
        return 0;
    }
    const struct file *target_file = by_fd(target);
    if (target_file && ((target_file->mode >> 12) == 8 || (target_file->mode >> 12) == 4))
        return -EP_EPERM; // regular files and directories never support epoll (Linux EPERM)
    zx_handle_t handle = handles[target].event ? handles[target].event : handles[target].connected;
    if (!handle)
        return -EP_EPERM;
    zx_info_handle_basic_t info;
    if (!zx_object_get_info(handle, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
        *source = (struct fl_poll_source){.handle = handle};
        if (info.type == ZX_OBJ_TYPE_CHANNEL) {
            source->read = ZX_CHANNEL_READABLE;
            source->hangup = ZX_CHANNEL_PEER_CLOSED;
        } else if (info.type == ZX_OBJ_TYPE_SOCKET) {
            source->read = ZX_SOCKET_READABLE;
            source->write = ZX_SOCKET_WRITABLE;
            source->hangup = ZX_SOCKET_PEER_CLOSED;
        } else {
            source->read = ZX_USER_SIGNAL_0;
            source->write = ZX_USER_SIGNAL_1;
        }
        if (!source_identity(source, koid))
            *koid_valid = 1;
        return 0;
    }
    return -EP_EPERM;
}

static long change_interest(int epfd, int op, int target, uintptr_t addr) {
    if ((unsigned)epfd >= MAXFD)
        return -EP_EBADF;
    int owner = (int)description(epfd);
    struct epoll_shared *s = epoll_state(owner);
    if (!s || !handles[owner].port)
        return -EP_EBADF;
    if (op < 1 || op > 3)
        return -EP_EINVAL;
    if ((unsigned)target >= MAXFD || (!by_fd(target) && !installed_linux_fd(target) &&
                                      !handles[target].watch))
        return -EP_EBADF;
    if ((unsigned)description(owner) == description(target))
        return -EP_EINVAL;

    uint64_t ev[2] = {0};
    if (op != 2 && __arch_copy_from_user(ev, (void *)addr, sizeof ev))
        return -EP_EFAULT;
    if (op != 2 && ((unsigned)ev[0] & EP_BIT_EXCLUSIVE)) {
        if (op != 1 || by_fd(target) == &epoll_node ||
            ((unsigned)ev[0] & ~EP_EXCLUSIVE_OK_BITS))
            return -EP_EINVAL;
    }

    struct fl_poll_source source = {0};
    zx_koid_t koid = 0;
    int koid_valid = 0;
    if (epoll_lookup_source(target, &source, &koid, &koid_valid))
        return -EP_EPERM;
    if (!koid_valid && op != 2)
        return -EP_EINVAL;
    if (op == 1 && by_fd(target) == &epoll_node && epoll_nest_rejected(owner, target))
        return -EP_EINVAL;

    if (op == 2) {
        if (epoll_lock(s))
            return -EP_EAGAIN;
        unsigned slot = MAXFD;
        for (unsigned i = 0; i < s->high; ++i) {
            struct epoll_record *r = &s->records[i];
            if (atomic_load(&r->generation) && r->registered == (unsigned)target &&
                (!koid_valid || r->source_koid == koid || (r->socket && source.socket))) {
                slot = i;
                break;
            }
        }
        if (slot == MAXFD) {
            epoll_unlock(s);
            return -EP_ENOENT;
        }
        unsigned generation = atomic_load(&s->records[slot].generation);
        struct interest **local = interest_owner_slot(owner, slot);
        if (*local)
            remove_interest(local);
        atomic_store(&s->records[slot].armed, 0);
        atomic_store(&s->records[slot].arm_owner, 0);
        atomic_store(&s->records[slot].generation, 0);
        atomic_fetch_add(&s->revision, 1);
        handles[owner].counter = atomic_load(&s->revision);
        epoll_unlock(s);
        (void)hub_watch_remove(handles[owner].epoll_vmo, slot, generation);
        zx_port_packet_t wake = {0};
        wake.type = ZX_PKT_TYPE_USER;
        (void)zx_port_queue(handles[owner].port, &wake);
        return 0;
    }

    unsigned mask = (unsigned)ev[0] & ~EP_BIT_WAKEUP;
    mask |= EP_ERR_HUP;
    struct interest *w = calloc(1, sizeof *w);
    if (!w)
        return -EP_ENOMEM;
    w->owner = owner;
    w->target = target;
    w->registered = target;
    w->mask = mask;
    w->data = ev[1];
    w->edge = !!(mask & EP_BIT_ET);
    w->port = handles[owner].port;
    w->source = source;
    w->source.interest = 0;
    if (source.socket) {
        int rc = fl_poll_subscribe(&w->source, mask);
        if (rc) {
            free(w);
            return rc;
        }
    } else {
        int pinned = pin_source(target, &w->source);
        if (pinned < 0) {
            free(w);
            return pinned;
        }
        w->pinned = (unsigned)pinned;
        if (by_fd(target) == &block_node) {
            w->block_ref = 1;
            ++block_monitor_refs;
        }
    }

    if (epoll_lock(s)) {
        free_interest(w);
        return -EP_EAGAIN;
    }
    unsigned slot = MAXFD, empty = MAXFD;
    for (unsigned i = 0; i < s->high; ++i) {
        struct epoll_record *r = &s->records[i];
        if (atomic_load(&r->generation) && r->registered == (unsigned)target &&
            r->source_koid == koid) {
            slot = i;
            break;
        }
        if (!atomic_load(&r->generation) && empty == MAXFD)
            empty = i;
    }
    if (slot == MAXFD && op != 1 && source.socket) {
        // Inherited socket watches can hold a different process-local watch
        // pointer in this process while denoting the same registered fd.
        for (unsigned i = 0; i < s->high; ++i) {
            struct epoll_record *r = &s->records[i];
            if (atomic_load(&r->generation) && r->socket && r->registered == (unsigned)target) {
                slot = i;
                break;
            }
        }
    }
    if (op == 1 && slot != MAXFD) {
        epoll_unlock(s);
        free_interest(w);
        return -EP_EEXIST;
    }
    if (op == 3 && slot == MAXFD) {
        epoll_unlock(s);
        free_interest(w);
        return -EP_ENOENT;
    }
    struct epoll_record *r;
    if (op == 3) {
        r = &s->records[slot];
        if (r->mask & EP_BIT_EXCLUSIVE) {
            epoll_unlock(s);
            free_interest(w);
            return -EP_EINVAL;
        }
    } else if (empty != MAXFD) {
        slot = empty;
        r = &s->records[slot];
    } else if (s->high < MAXFD) {
        slot = s->high++;
        r = &s->records[slot];
    } else {
        epoll_unlock(s);
        free_interest(w);
        return -EP_ENOMEM;
    }

    unsigned previous = atomic_load(&r->generation);
    struct interest **old_link = interest_owner_slot(owner, slot);
    if (*old_link)
        remove_interest(old_link);
    unsigned generation = ++s->next_generation;
    if (!generation)
        generation = ++s->next_generation;
    atomic_store(&r->armed, 0);
    atomic_store(&r->arm_owner, 0);
    r->disabled = 0;
    r->mask = w->mask;
    r->data = w->data;
    r->registered = w->registered;
    r->edge = w->edge;
    save_source(r, &w->source, koid);
#ifdef FL_CORE_IMAGES
    const struct guest_handle *h = &handles[description(target)];
    const char *name = (const char *)h->address;
    if (h->listener && h->length == sizeof "/dev/unix/socket/paramservice" - 1 &&
        !memcmp(name, "/dev/unix/socket/paramservice", h->length))
        atomic_fetch_or(&s->diagnostic, 1);
    if (h->datagram && h->length == sizeof "/dev/unix/socket/hisysevent" - 1 &&
        !memcmp(name, "/dev/unix/socket/hisysevent", h->length))
        atomic_fetch_or(&s->diagnostic, 2);
#endif
    atomic_store(&r->generation, generation);
    w->slot = slot;
    w->generation = generation;
    w->next = interests;
    interests = w;
    initial_arm_locked(w);
    atomic_fetch_add(&s->revision, 1);
    handles[owner].counter = atomic_load(&s->revision);
    epoll_unlock(s);

    if (previous)
        (void)hub_watch_remove(handles[owner].epoll_vmo, slot, previous);
    if (!publishable_interest(w))
        (void)publish_interest(owner, w);
    zx_port_packet_t wake = {0};
    wake.type = ZX_PKT_TYPE_USER;
    (void)zx_port_queue(handles[owner].port, &wake);
    return 0;
}

// A Zircon one-shot wait owns its queued packet until consumed. Avoid
// injecting a second packet for the same token. Suspected stale local
// observers can be replaced when the port is empty and no other waiter
// could have a packet in flight. The cold check is bounded to 4 Hz per
// private epoll; short timer waits rely solely on the existing observers.
static int epoll_presleep_revalidate(int owner, struct epoll_shared *s, zx_time_t deadline) {
    if (atomic_load(&s->retry))
        (void)epoll_resume(owner);
    zx_time_t now = zx_clock_get_monotonic();
    if (deadline - now >= 50000000LL && !atomic_load(&s->exported) &&
        !s->sleeping && now >= s->next_check) {
        if (epoll_lock(s))
            return 0;
        s->next_check = now + 250000000LL;
        for (struct interest *w = interests; w; w = w->next) {
            if (w->owner != owner || w->slot >= s->high || !w->token || w->edge)
                continue;
            struct epoll_record *r = &s->records[w->slot];
            if (atomic_load(&r->generation) != w->generation || r->disabled ||
                !atomic_load(&r->armed) || atomic_load(&r->arm_owner) != epoll_owner_id())
                continue;
            ++s->probes;
            if (!sample_interest(w, NULL))
                continue;
            (void)zx_port_cancel(w->port, w->source.handle, w->token);
            w->token = 0;
            atomic_store(&r->armed, 0);
            atomic_store(&r->arm_owner, 0);
            ++s->repairs;
            (void)arm_interest_locked(w, 0);
        }
        epoll_unlock(s);
    }
    return !atomic_load(&s->retry);
}

static long wait_interest(int owner, uintptr_t dst, int limit, zx_time_t deadline) {
    if (limit < 1 || limit > 134217727)
        return -EP_EINVAL;
    owner = description(owner);
    struct epoll_shared *s = epoll_state(owner);
    zx_handle_t port = handles[owner].port;
    if (!s || !port)
        return -EP_EBADF;
#ifdef FL_CORE_IMAGES
    // Only trace the two startup listener loops. Separate time outside
    // epoll (callbacks and synchronous exec) from time spent in epoll.
    unsigned trace = atomic_load(&s->diagnostic);
    zx_time_t began = trace ? zx_clock_get_monotonic() : 0;
    zx_time_t prev = trace ? atomic_load(&s->last_return) : 0;
#endif
    (void)epoll_refresh(owner);
    (void)epoll_resume(owner);
    int has_nested = epoll_owner_has_nested(owner);
    if (has_nested)
        epoll_pump_nested(owner);

    uint64_t seen[MAXFD / 64];
    memset(seen, 0, sizeof seen);
    int count = 0, error = 0, wake_consumed = 0;
    unsigned long budget = (unsigned long)limit * 32 + 1024;
    while (count < limit && budget--) {
        has_nested = epoll_owner_has_nested(owner);
        zx_port_packet_t pkt;
        int status = zx_port_wait(port, 0, &pkt);
        if (status == ZX_ERR_TIMED_OUT && !count && deadline > zx_clock_get_monotonic() &&
            !fl_poll_interrupted()) {
            // Inner source handles do not signal the inner event directly; a
            // bounded slice lets an outer waiter pump nested readiness without
            // shortening the caller's overall timeout.
            zx_time_t slice = deadline;
            if (has_nested && (slice == ZX_TIME_INFINITE ||
                               slice > zx_clock_get_monotonic() + 10000000LL))
                slice = zx_clock_get_monotonic() + 10000000LL;
            if (!epoll_presleep_revalidate(owner, s, deadline)) {
                zx_time_t retry = zx_clock_get_monotonic() + 50000000LL;
                if (slice > retry)
                    slice = retry;
                ++s->retry_slices;
            }
            if (!atomic_load(&s->exported))
                ++s->sleeping;
            if (wake_consumed) {
                fl_poll_refresh();
                wake_consumed = 0;
            }
            guest_wait_unlock();
            status = zx_port_wait(port, slice, &pkt);
            guest_wait_lock();
            s = epoll_state(owner);
            if (!s || handles[owner].epoll != s || handles[owner].port != port)
                return count;
            if (!atomic_load(&s->exported) && s->sleeping)
                --s->sleeping;
            if (!status)
                (void)epoll_refresh(owner);
            if (status == ZX_ERR_TIMED_OUT && slice < deadline &&
                (deadline == ZX_TIME_INFINITE || deadline > zx_clock_get_monotonic()) &&
                !fl_poll_interrupted()) {
                budget++;
                if (has_nested)
                    epoll_pump_nested(owner);
                continue;
            }
        }
        if (status == ZX_ERR_TIMED_OUT) {
            if (!count && deadline && fl_poll_interrupted())
                error = -EP_EINTR;
            break;
        }
        if (status) {
            error = -EP_EIO;
            break;
        }

        if (!pkt.key) {
            fl_poll_wake_consumed(port);
            wake_consumed = 1;
            (void)epoll_refresh(owner);
            (void)epoll_resume(owner);
            continue;
        }

        unsigned slot = (unsigned)pkt.key - 1;
        unsigned generation = (unsigned)(pkt.key >> 32);
        if (slot >= MAXFD)
            continue;
        if (epoll_lock(s)) {
            // Preserve the consumed one-shot on transient cross-process contention.
            zx_port_packet_t pending = {.key = pkt.key, .type = ZX_PKT_TYPE_USER};
            if (zx_port_queue(port, &pending))
                error = -EP_EIO;
            else
                error = -EP_EAGAIN;
            break;
        }
        if (slot >= s->high) {
            epoll_unlock(s);
            continue;
        }
        struct epoll_record *r = &s->records[slot];
        if (!generation || atomic_load(&r->generation) != generation || !atomic_load(&r->armed)) {
            epoll_unlock(s);
            continue;
        }
        if (seen[slot / 64] & (1ULL << (slot % 64))) {
            atomic_store(&r->armed, 0);
            atomic_store(&r->arm_owner, 0);
            atomic_store(&s->retry, 1);
            struct interest *dup = *interest_owner_slot(owner, slot);
            if (dup && dup->generation == generation)
                dup->token = 0;
            epoll_unlock(s);
            continue;
        }

        struct interest *w = *interest_owner_slot(owner, slot);
        if (!w || w->generation != generation || (!w->source.socket && !w->source.handle)) {
            epoll_unlock(s);
            (void)epoll_refresh(owner);
            if (epoll_lock(s)) {
                zx_port_packet_t pending = {.key = pkt.key, .type = ZX_PKT_TYPE_USER};
                error = zx_port_queue(port, &pending) ? -EP_EIO : -EP_EAGAIN;
                break;
            }
            r = &s->records[slot];
            if (atomic_load(&r->generation) != generation || !atomic_load(&r->armed)) {
                epoll_unlock(s);
                continue;
            }
            w = *interest_owner_slot(owner, slot);
            if (!w || w->generation != generation || (!w->source.socket && !w->source.handle)) {
                epoll_unlock(s);
                // A peer that holds the target handle can consume this packet.
                zx_port_packet_t pending = {.key = pkt.key, .type = ZX_PKT_TYPE_USER};
                if (zx_port_queue(port, &pending))
                    error = -EP_EIO;
                break;
            }
        }

        atomic_store(&r->armed, 0);
        atomic_store(&r->arm_owner, 0);
        w->token = 0;
        if (r->disabled) {
            epoll_unlock(s);
            continue;
        }
        w->mask = r->mask;
        w->data = r->data;
        w->edge = r->edge;
        zx_signals_t seen_sig = 0;
        unsigned ready = sample_interest(w, &seen_sig);
        if (!ready) {
            (void)arm_interest_locked(w, seen_sig && w->edge);
            epoll_unlock(s);
            continue;
        }

        uint64_t event[2] = {ready & (r->mask | EP_ERR_HUP), r->data};
        if (w->edge && !(r->mask & EP_BIT_ONESHOT)) {
            (void)arm_interest_locked(w, 1);
            event[0] = (event[0] | sample_interest(w, NULL)) & (r->mask | EP_ERR_HUP);
        }
        if (copyout(dst, event, sizeof event) < 0) {
            if (w->token)
                (void)zx_port_cancel(w->port, w->source.handle, w->token);
            w->token = 0;
            atomic_store(&r->armed, 0);
            atomic_store(&r->arm_owner, 0);
            atomic_store(&s->retry, 1);
            epoll_unlock(s);
            error = -EP_EFAULT;
            break;
        }
#ifdef FL_WEB_POLL_TRACE
        unsigned client = atomic_load_explicit(&web_client_pid, memory_order_relaxed);
        if (client && w->target >= 0) {
            static unsigned samples[256];
            unsigned hit = ++samples[(unsigned)w->target % 256];
            if (hit <= 2 || !(hit & (hit - 1))) {
                const struct file *f = by_fd(w->target);
                const char *kind = f == &socket_node ? "unix" : f == &inet_socket_node ? "inet" :
                    f == &event_node ? "event" : f == &timer_node ? "timer" :
                    f == &epoll_node ? "epoll" : "other";
                char msg[180];
                snprintf(msg, sizeof msg, "FL_WEB_POLL pid=%u tid=%u ep=%d fd=%d kind=%s mask=%x ready=%x n=%u ms=%ld\n",
                         client, fl_signal_reader(), owner, w->target, kind, w->mask,
                         (unsigned)event[0], hit, (long)(zx_clock_get_monotonic()/1000000));
                zx_debug_write(msg, strlen(msg));
            }
        }
#endif
        seen[slot / 64] |= 1ULL << (slot % 64);
        if (r->mask & EP_BIT_ONESHOT) {
            r->disabled = 1;
            atomic_fetch_add(&s->revision, 1);
        } else if (!w->edge) {
            atomic_store(&s->retry, 1);
        }
        if (!w->source.socket && (seen_sig & w->source.priority))
            (void)zx_object_signal(w->source.handle, w->source.priority, 0);
        epoll_unlock(s);
        dst += sizeof event;
        ++count;
    }
    (void)epoll_resume(owner);
#ifdef FL_CORE_IMAGES
    if (trace) {
        zx_time_t end = zx_clock_get_monotonic();
        long long gap_ms = prev && began > prev ? (began - prev) / 1000000 : 0;
        long long wait_ms = (end - began) / 1000000;
        atomic_store(&s->last_return, end);
        unsigned long long n = ++s->waits;
        s->deliveries += count;
        if (n <= 4 || !(n & (n - 1)) ||
            (end < 60000000000LL && (gap_ms >= 1000 || wait_ms >= 2000))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char text[256];
            snprintf(text, sizeof text,
                     "FL_EP_LOOP pid=%u fd=%d sources=%u ms=%lld waits=%llu delivered=%llu gap_ms=%lld wait_ms=%lld probes=%llu repairs=%llu retry_slices=%llu\n",
                     pid, owner, trace, (long long)(end / 1000000), n,
                     (unsigned long long)atomic_load(&s->deliveries), gap_ms, wait_ms,
                     (unsigned long long)s->probes, (unsigned long long)s->repairs,
                     (unsigned long long)atomic_load(&s->retry_slices));
            zx_debug_write(text, strlen(text));
        }
    }
#endif
    return count ? count : error;
}

// ARM64 epoll_pwait2 takes a timespec pointer and never writes it back.
// Linux set_user_sigmask ignores sigsetsize when sigmask is NULL. Both wait
// entry points require maxevents in [1, INT_MAX / sizeof(epoll_event)].
static long guest_epoll_wait(long nr, int fd, const uint64_t *x) {
    if ((unsigned)fd >= MAXFD || by_fd(fd) != &epoll_node)
        return -EP_EBADF;
    int maxevents = (int)x[2];
    if (maxevents < 1 || maxevents > 134217727)
        return -EP_EINVAL;
    if (!x[1])
        return -EP_EFAULT;
    if (x[4] && x[5] != sizeof(uint64_t))
        return -EP_EINVAL;
    struct guest_poll_wait wait;
    int rc = poll_prepare(&wait, nr, x[3], x[4], x[5], handles[fd].port);
    if (rc)
        return rc;
    return poll_complete(&wait, wait_interest(fd, x[1], maxevents, wait.deadline));
}

#undef EP_BIT_READ
#undef EP_BIT_ERR
#undef EP_BIT_HUP
#undef EP_BIT_EXCLUSIVE
#undef EP_BIT_WAKEUP
#undef EP_BIT_ONESHOT
#undef EP_BIT_ET
#undef EP_BIT_PRIVATE
#undef EP_EXCLUSIVE_OK_BITS
#undef EP_ERR_HUP
#undef EPOLL_SHARED_MAGIC
#undef EP_MAX_NESTS
