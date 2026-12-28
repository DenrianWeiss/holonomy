// SPDX-License-Identifier: GPL-2.0-only
// One accounting group per guest PID. The supervisor does not reuse PIDs
// during a boot. Huawei's ledger batches charges before entering this PAL.
#include <liblinux/ledger.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <zircon/syscalls.h>

struct account {
    int pid;
    struct fl_io_pages pages;
    unsigned long limit;
    fl_pressure_fn notify;
    struct account *next;
};
static struct account *buckets[128];
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;

static struct account **find(int pid) {
    struct account **link = &buckets[(unsigned)pid % 128];
    while (*link && (*link)->pid != pid)
        link = &(*link)->next;
    return link;
}

static unsigned charge(unsigned long pages, int pid, int gpu) {
    if (pid <= 0 || !pages)
        return 0;
    pthread_mutex_lock(&guard);
    struct account **slot = find(pid);
    if (!*slot) {
        *slot = calloc(1, sizeof **slot);
        if (*slot)
            (*slot)->pid = pid;
    }
    unsigned group = 0;
    if (*slot) {
        unsigned long *total = gpu ? &(*slot)->pages.gpu : &(*slot)->pages.dma_buf;
        if (pages <= ULONG_MAX - *total) {
            *total += pages;
            group = pid;
        }
    }
    pthread_mutex_unlock(&guard);
    return group;
}

static void uncharge(unsigned long pages, unsigned group, int gpu) {
    if (!group || group > INT_MAX || !pages)
        return;
    pthread_mutex_lock(&guard);
    struct account **slot = find((int)group);
    struct account *entry = *slot;
    if (entry) {
        unsigned long *total = gpu ? &entry->pages.gpu : &entry->pages.dma_buf;
        if (pages <= *total)
            *total -= pages;
        if (!entry->pages.dma_buf && !entry->pages.gpu && !entry->notify) {
            *slot = entry->next;
            free(entry);
        }
    }
    pthread_mutex_unlock(&guard);
}

int fl_io_usage(int pid, struct fl_io_pages *out) {
    if (!out || pid <= 0)
        return -22;
    pthread_mutex_lock(&guard);
    struct account *entry = *find(pid);
    *out = entry ? entry->pages : (struct fl_io_pages){0};
    pthread_mutex_unlock(&guard);
    return 0;
}
unsigned liblinux_pal_dmabuf_memcg_charge(unsigned long pages, int pid) {
    return charge(pages, pid, 0);
}
unsigned liblinux_pal_gpu_memcg_charge(unsigned long pages, int pid) {
    return charge(pages, pid, 1);
}
void liblinux_pal_dmabuf_memcg_uncharge(unsigned long pages, unsigned id) {
    uncharge(pages, id, 0);
}
void liblinux_pal_gpu_memcg_uncharge(unsigned long pages, unsigned id) {
    uncharge(pages, id, 1);
}

// Register only live guest PIDs. The supervisor callback must remain valid
// through shutdown and recheck the PID before taking action on a snapshot.
int fl_dmabuf_monitor(int pid, fl_pressure_fn notify) {
    if (pid <= 0)
        return -22;
    pthread_mutex_lock(&guard);
    struct account **slot = find(pid);
    if (!*slot && notify) {
        *slot = calloc(1, sizeof **slot);
        if (*slot)
            (*slot)->pid = pid;
    }
    struct account *a = *slot;
    int rc = notify && !a ? -12 : 0;
    if (a) {
        a->notify = notify;
        if (!notify) {
            a->limit = 0;
            if (!a->pages.dma_buf && !a->pages.gpu) {
                *slot = a->next;
                free(a);
            }
        }
    }
    pthread_mutex_unlock(&guard);
    return rc;
}

static int threshold(int pid, unsigned long *value, int set) {
    if (pid <= 0 || !value || (set && !*value))
        return -22;
    pthread_mutex_lock(&guard);
    struct account *a = *find(pid);
    int rc = -3;
    if (a && a->notify) {
        if (set)
            a->limit = *value;
        else
            *value = a->limit;
        rc = 0;
    }
    pthread_mutex_unlock(&guard);
    return rc;
}
int liblinux_pal_ldk_dmabuf_process_thread_get(int pid, unsigned long *value) {
    return threshold(pid, value, 0);
}
int liblinux_pal_ldk_dmabuf_process_thread_set(int pid, unsigned long value) {
    return threshold(pid, &value, 1);
}

int liblinux_pal_ldk_dmabuf_quickscan(void) {
    struct alert {
        fl_pressure_fn notify;
        int pid;
        unsigned long bytes, limit;
    };
    unsigned long page = zx_system_get_page_size();
    size_t capacity = 0, used = 0;
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < sizeof buckets / sizeof *buckets; i++)
        for (struct account *a = buckets[i]; a; a = a->next)
            if (a->notify && a->limit)
                capacity++;
    struct alert *alerts = capacity ? calloc(capacity, sizeof *alerts) : NULL;
    if (!alerts) {
        pthread_mutex_unlock(&guard);
        return capacity ? -12 : -61;
    }
    for (unsigned i = 0; i < sizeof buckets / sizeof *buckets; i++)
        for (struct account *a = buckets[i]; a; a = a->next) {
            unsigned long pages = a->pages.dma_buf;
            if (a->notify && a->limit && pages > a->limit / page)
                alerts[used++] = (struct alert){a->notify, a->pid,
                    pages > ULONG_MAX / page ? ULONG_MAX : pages * page, a->limit};
        }
    pthread_mutex_unlock(&guard);
    int rc = 0;
    for (size_t i = 0; i < used; i++) {
        struct alert *a = alerts + i;
        int result = a->notify(a->pid, a->bytes, a->limit);
        if (!rc)
            rc = result;
    }
    free(alerts);
    return rc;
}

#include <liblinux/caps.h>
static _Thread_local struct fl_mlock_budget *bound;
void fl_mlock_bind(struct fl_mlock_budget *budget) {
    bound = budget;
}
void fl_mlock_limit(struct fl_mlock_budget *budget, unsigned long bytes) {
    pthread_mutex_lock(&guard);
    budget->limit = bytes;
    pthread_mutex_unlock(&guard);
}
int liblinux_pal_charge_mlock(unsigned long bytes) {
    if (!bound)
        return -3;
    if (!bytes || bytes % zx_system_get_page_size())
        return -22;
    pthread_mutex_lock(&guard);
    int rc = -12;
    if (bytes <= ULONG_MAX - bound->used &&
        (bound->used + bytes <= bound->limit || liblinux_pal_capable(14, 1))) {
        bound->used += bytes;
        rc = 0;
    }
    pthread_mutex_unlock(&guard);
    return rc;
}
int liblinux_pal_uncharge_mlock(unsigned long bytes) {
    if (!bound)
        return -3;
    if (!bytes || bytes % zx_system_get_page_size())
        return -22;
    pthread_mutex_lock(&guard);
    int rc = -22;
    if (bytes <= bound->used) {
        bound->used -= bytes;
        rc = 0;
    }
    pthread_mutex_unlock(&guard);
    return rc;
}
