// SPDX-License-Identifier: GPL-2.0-only
// Per-process FFRT BlockAware state. The runner serializes all operations
// under its guest gate. Only fl_ba_snapshot may race a publisher. Keep
// registered thread slots stable until exit and destroy before unmapping.
// Layout: Huawei 7.0 hmkernel/ulwt/kinfo.h and OpenHarmony FFRT
// include/eu/blockaware.h, src/eu/execute_unit.cpp (MonitorMain).
#ifndef FL_BLOCKAWARE_H
#define FL_BLOCKAWARE_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

enum { FL_BA_DOMAINS = 16 };
enum fl_ba_state { FL_BA_UNREGISTERED, FL_BA_RUNNING, FL_BA_SLEEPING, FL_BA_BLOCKED };
struct fl_ba_info { uint32_t running, sleeping, blocked; };
struct fl_ba_watermark { uint32_t low, high; };
struct fl_ba_cond {
    struct fl_ba_watermark local[FL_BA_DOMAINS], global;
    uint8_t check_ahead, padding[3];
};
struct fl_ba_page {
    uint32_t seq;
    struct fl_ba_info local[FL_BA_DOMAINS], global;
    uint32_t silent_mode[FL_BA_DOMAINS];
};
_Static_assert(sizeof(struct fl_ba_info) == 12 && offsetof(struct fl_ba_page, local) == 4 &&
               offsetof(struct fl_ba_page, global) == 196 &&
               offsetof(struct fl_ba_page, silent_mode) == 208 &&
               sizeof(struct fl_ba_page) == 272, "FFRT kinfo page");
_Static_assert(sizeof(struct fl_ba_cond) == 140 && offsetof(struct fl_ba_cond, global) == 128 &&
               offsetof(struct fl_ba_cond, check_ahead) == 136, "FFRT wake condition");

struct fl_ba_thread {
    struct fl_ba *owner;
    struct fl_ba_thread *prev, *next;
    unsigned domain;
    enum fl_ba_state state;
};
struct fl_ba {
    struct fl_ba_page *page;
    struct fl_ba_thread *head;
    struct fl_ba_info local[FL_BA_DOMAINS], global;
    uint32_t seq;
    struct fl_ba_cond cond;
    int watching, pending;
};
static inline int fl_ba_ready(const struct fl_ba *b) { return b && b->page; }
static inline int fl_ba_registered(const struct fl_ba_thread *t) { return t && t->owner; }

// Never trust guest-writable sequence or counters. Publish a short odd
// interval with a writer barrier, followed by a release of the even count.
// Only touch the affected domain and the total on the blocking hot path.
static inline void fl_ba_store(struct fl_ba_info *out, const struct fl_ba_info *src) {
    __atomic_store_n(&out->running, src->running, __ATOMIC_RELAXED);
    __atomic_store_n(&out->sleeping, src->sleeping, __ATOMIC_RELAXED);
    __atomic_store_n(&out->blocked, src->blocked, __ATOMIC_RELAXED);
}
static inline void fl_ba_publish(struct fl_ba *b, unsigned domain) {
    struct fl_ba_page *p = b->page;
    __atomic_store_n(&p->seq, b->seq + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (domain < FL_BA_DOMAINS)
        fl_ba_store(&p->local[domain], &b->local[domain]);
    else
        for (unsigned i = 0; i < FL_BA_DOMAINS; ++i)
            fl_ba_store(&p->local[i], &b->local[i]);
    fl_ba_store(&p->global, &b->global);
    b->seq += 2u;
    __atomic_store_n(&p->seq, b->seq, __ATOMIC_RELEASE);
}
static inline struct fl_ba_info fl_ba_load(const struct fl_ba_info *src) {
    return (struct fl_ba_info){
        __atomic_load_n(&src->running, __ATOMIC_RELAXED),
        __atomic_load_n(&src->sleeping, __ATOMIC_RELAXED),
        __atomic_load_n(&src->blocked, __ATOMIC_RELAXED)};
}
// A bounded reader for tests and diagnostics. No spinning on a guest page.
static inline int fl_ba_snapshot(const struct fl_ba_page *page, struct fl_ba_page *out) {
    if (!page || !out || page == out)
        return -EINVAL;
    uint32_t seq = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
    if (seq & 1u)
        return -EAGAIN;
    struct fl_ba_page copy = {.seq = seq};
    for (unsigned i = 0; i < FL_BA_DOMAINS; ++i) {
        copy.local[i] = fl_ba_load(&page->local[i]);
        copy.silent_mode[i] = __atomic_load_n(&page->silent_mode[i], __ATOMIC_RELAXED);
    }
    copy.global = fl_ba_load(&page->global);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&page->seq, __ATOMIC_RELAXED) != seq)
        return -EAGAIN;
    *out = copy;
    return 0;
}
static inline int fl_ba_init(struct fl_ba *b, struct fl_ba_page *page) {
    if (!b || !page || (uintptr_t)page % _Alignof(struct fl_ba_page))
        return -EINVAL;
    if (fl_ba_ready(b))
        return -EALREADY;
    *b = (struct fl_ba){.page = page};
    for (unsigned i = 0; i < FL_BA_DOMAINS; ++i)
        __atomic_store_n(&page->silent_mode[i], 0, __ATOMIC_RELAXED);
    fl_ba_publish(b, FL_BA_DOMAINS);
    return 0;
}

// The public kernel headers describe watermarks but omit the vendor
// comparator. FFRT uses [0, UINT_MAX] for monitored QoS, [0,0] otherwise,
// and tests running <= low. Model inclusive crossings for both bounds.
// Never signal for empty groups or create an event by counting idle workers
// as blocked. Voluntary sleepers still participate in the snapshot.
static inline int fl_ba_valid_cond(const struct fl_ba_cond *c) {
    if (!c || c->check_ahead > 1 || c->global.low > c->global.high)
        return 0;
    for (unsigned i = 0; i < FL_BA_DOMAINS; ++i)
        if (c->local[i].low > c->local[i].high)
            return 0;
    return 1;
}
static inline int fl_ba_level(struct fl_ba_info v, struct fl_ba_watermark w) {
    if (!w.high || !(v.running || v.blocked))
        return 0;
    return v.running <= w.low || v.running >= w.high;
}
static inline int fl_ba_silent(const struct fl_ba *b, unsigned domain) {
    return __atomic_load_n(&b->page->silent_mode[domain], __ATOMIC_RELAXED) != 0;
}
static inline int fl_ba_match(const struct fl_ba *b, const struct fl_ba_cond *c) {
    if (!fl_ba_ready(b) || !fl_ba_valid_cond(c))
        return 0;
    int global = fl_ba_level(b->global, c->global);
    for (unsigned i = 0; i < FL_BA_DOMAINS; ++i)
        if ((b->local[i].running || b->local[i].blocked) && !fl_ba_silent(b, i) &&
            (global || fl_ba_level(b->local[i], c->local[i])))
            return 1;
    return 0;
}
static inline int fl_ba_watch(struct fl_ba *b, const struct fl_ba_cond *c) {
    if (!fl_ba_ready(b))
        return -ENODEV;
    if (!fl_ba_valid_cond(c))
        return -EINVAL;
    b->cond = *c;
    b->watching = 1;
    b->pending = c->check_ahead && fl_ba_match(b, c);
    return 0;
}
static inline void fl_ba_unwatch(struct fl_ba *b) {
    if (b) {
        b->watching = b->pending = 0;
        b->cond = (struct fl_ba_cond){0};
    }
}
static inline int fl_ba_pending(const struct fl_ba *b) {
    return fl_ba_ready(b) && b->watching && b->pending;
}
static inline int fl_ba_consume(struct fl_ba *b) {
    if (!fl_ba_ready(b) || !b->watching)
        return -ENODEV;
    if (!b->pending)
        return -EAGAIN;
    b->pending = 0;
    return 0;
}

static inline int fl_ba_crossed(uint32_t before, struct fl_ba_info now, struct fl_ba_watermark w) {
    return fl_ba_level(now, w) &&
           ((before > w.low && now.running <= w.low) ||
            (before < w.high && now.running >= w.high));
}
static inline void fl_ba_count(struct fl_ba_info *v, enum fl_ba_state state, int delta) {
    switch (state) {
    case FL_BA_RUNNING: v->running += delta; break;
    case FL_BA_SLEEPING: v->sleeping += delta; break;
    case FL_BA_BLOCKED: v->blocked += delta; break;
    case FL_BA_UNREGISTERED: break;
    }
}
static inline void fl_ba_transition(struct fl_ba *b, struct fl_ba_thread *t, enum fl_ba_state state) {
    struct fl_ba_info *local = &b->local[t->domain];
    uint32_t old_local = local->running, old_global = b->global.running;
    fl_ba_count(local, t->state, -1);
    fl_ba_count(&b->global, t->state, -1);
    fl_ba_count(local, state, 1);
    fl_ba_count(&b->global, state, 1);
    t->state = state;
    fl_ba_publish(b, t->domain);
    if (b->watching && !b->pending && !fl_ba_silent(b, t->domain) &&
        (fl_ba_crossed(old_local, *local, b->cond.local[t->domain]) ||
         fl_ba_crossed(old_global, b->global, b->cond.global)))
        b->pending = 1;
}
static inline int fl_ba_register(struct fl_ba *b, struct fl_ba_thread *t, unsigned domain) {
    if (!fl_ba_ready(b))
        return -ENODEV;
    if (!t || domain >= FL_BA_DOMAINS)
        return -EINVAL;
    if (fl_ba_registered(t))
        return -EALREADY;
    *t = (struct fl_ba_thread){.owner = b, .domain = domain, .next = b->head};
    if (b->head)
        b->head->prev = t;
    b->head = t;
    fl_ba_transition(b, t, FL_BA_RUNNING);
    return 0;
}
static inline int fl_ba_unregister(struct fl_ba *b, struct fl_ba_thread *t) {
    if (!fl_ba_ready(b))
        return -ENODEV;
    if (!t || t->owner != b)
        return -ENOENT;
    fl_ba_transition(b, t, FL_BA_UNREGISTERED);
    if (t->prev)
        t->prev->next = t->next;
    else
        b->head = t->next;
    if (t->next)
        t->next->prev = t->prev;
    *t = (struct fl_ba_thread){0};
    return 0;
}
static inline int fl_ba_exit(struct fl_ba *b, struct fl_ba_thread *t) {
    return fl_ba_registered(t) ? fl_ba_unregister(b, t) : 0;
}
static inline int fl_ba_block(struct fl_ba *b, struct fl_ba_thread *t, uint64_t sleep_depth) {
    if (!fl_ba_ready(b))
        return -ENODEV;
    if (!t || t->owner != b)
        return -ENOENT;
    if (t->state != FL_BA_RUNNING)
        return -EALREADY;
    fl_ba_transition(b, t, sleep_depth ? FL_BA_SLEEPING : FL_BA_BLOCKED);
    return 0;
}
static inline int fl_ba_unblock(struct fl_ba *b, struct fl_ba_thread *t) {
    if (!fl_ba_ready(b))
        return -ENODEV;
    if (!t || t->owner != b)
        return -ENOENT;
    if (t->state != FL_BA_BLOCKED && t->state != FL_BA_SLEEPING)
        return -EALREADY;
    fl_ba_transition(b, t, FL_BA_RUNNING);
    return 0;
}
static inline void fl_ba_destroy(struct fl_ba *b) {
    if (!fl_ba_ready(b))
        return;
    while (b->head) {
        struct fl_ba_thread *t = b->head;
        b->head = t->next;
        *t = (struct fl_ba_thread){0};
    }
    struct fl_ba_page *page = b->page;
    *b = (struct fl_ba){.page = page, .seq = b->seq};
    fl_ba_publish(b, FL_BA_DOMAINS);
    b->page = NULL;
}
#endif
