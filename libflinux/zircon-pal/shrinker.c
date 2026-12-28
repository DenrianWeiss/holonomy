// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/ram.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>

// The union shrinker and native buddy both register with a NULL pool.
// Upstream unregister only initializes priv. Never read either callback
// from its argument. Serial scans allow callbacks to free pages, remove
// themselves, or attempt another slow allocation without recursive reclaim.
struct entry {
    const struct liblinux_page_allocator *pool;
    struct liblinux_pal_sub_shrinker ops;
    struct entry *next;
    unsigned long serial;
    bool detached, self_removed;
};
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t idle = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t scan_lock = PTHREAD_MUTEX_INITIALIZER;
static struct entry *head, *active;
static unsigned long sequence;
static _Thread_local bool scanning;

void liblinux_pal_sub_shrinker_register(const struct liblinux_page_allocator *pool,
                                        struct liblinux_pal_sub_shrinker ops) {
    if (!ops.query || !ops.shrink || !ops.priv)
        return;
    struct entry *node = malloc(sizeof *node);
    if (!node)
        __builtin_trap(); // The registration ABI has no error return.
    pthread_mutex_lock(&guard);
    for (struct entry *p = head; p; p = p->next) {
        if (p->pool == pool && p->ops.priv == ops.priv) {
            pthread_mutex_unlock(&guard);
            free(node);
            return;
        }
    }
    *node = (struct entry){.pool = pool, .ops = ops, .next = head, .serial = ++sequence};
    head = node;
    pthread_mutex_unlock(&guard);
}

void liblinux_pal_sub_shrinker_unregister(const struct liblinux_page_allocator *pool,
                                          struct liblinux_pal_sub_shrinker ops) {
    pthread_mutex_lock(&guard);
    struct entry **link = &head;
    while (*link && ((*link)->pool != pool || (*link)->ops.priv != ops.priv))
        link = &(*link)->next;
    struct entry *node = *link;
    if (node) {
        *link = node->next;
        node->detached = true;
        if (active == node && scanning) {
            // This callback will release the entry as it leaves the scan.
            node->self_removed = true;
            pthread_mutex_unlock(&guard);
            return;
        }
        while (active == node)
            pthread_cond_wait(&idle, &guard);
        free(node);
    }
    pthread_mutex_unlock(&guard);
}

// scan_lock serializes whole scans so active and self_removed stay owned by
// one thread at a time. Lock order is always scan_lock then guard; callbacks
// run with neither guard nor any lock needed by unregister held, and a
// recursive call on this thread returns 0 instead of locking scan_lock.
unsigned long fl_reclaim_pages(const struct liblinux_page_allocator *pool, unsigned long target) {
    if (!target || scanning)
        return 0;
    unsigned long freed = 0;
    // IOFAST may enter with a native filesystem or buddy lock needed by
    // the active scan. Reclaim is optional, never join that lock chain.
    // The allocator retries take() once even when this scan is skipped.
    if (pool) {
        if (pthread_mutex_trylock(&scan_lock))
            return 0;
    } else {
        pthread_mutex_lock(&scan_lock);
    }
    scanning = true;
    pthread_mutex_lock(&guard);
    unsigned long cursor = sequence;
    while (freed < target) {
        struct entry *p = head;
        while (p && (p->serial > cursor || (p->pool && p->pool != pool)))
            p = p->next;
        if (!p)
            break;
        cursor = p->serial - 1;
        active = p;
        pthread_mutex_unlock(&guard);
        unsigned long count = p->ops.query(p->ops.priv);
        pthread_mutex_lock(&guard);
        if (count && !p->detached) {
            unsigned long ask = target - freed;
            if (ask > count)
                ask = count;
            pthread_mutex_unlock(&guard);
            unsigned long n = p->ops.shrink(p->ops.priv, ask > INT_MAX ? INT_MAX : (int)ask);
            freed = n > ULONG_MAX - freed ? ULONG_MAX : freed + n;
            pthread_mutex_lock(&guard);
        }
        active = NULL;
        if (p->self_removed)
            free(p);
        pthread_cond_broadcast(&idle);
    }
    scanning = false;
    pthread_mutex_unlock(&guard);
    pthread_mutex_unlock(&scan_lock);
    return freed;
}
