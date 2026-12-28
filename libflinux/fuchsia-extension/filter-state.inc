// SPDX-License-Identifier: GPL-2.0-only
// Huawei 6.6 kernel/seccomp.c: seccomp_attach_filter, seccomp_sync_threads,
// seccomp_run_filters. Each guest thread group has one registry.
#include <liblinux/fl_seccomp.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <threads.h>

enum { FILTER_PATH_LIMIT = (1 << 18) / sizeof(struct fl_insn) };
struct filter_node {
    struct filter_node *prev;
    unsigned refs, cost, len, log;
    struct fl_insn program[];
};
static struct filter_node strict_policy;
struct filter_task {
    int tid, pending;
    atomic_uint nnp;
    _Atomic(struct filter_node *) head;
};
static struct filter_task filter_tasks[FL_THREAD_SLOTS];
static _Thread_local struct filter_task *current_filter;
static _Thread_local int filter_log;
static mtx_t filter_mutex;
static once_flag filter_once = ONCE_FLAG_INIT;
static void filter_init_mutex(void) {
    if (mtx_init(&filter_mutex, mtx_plain) != thrd_success)
        abort();
}
static void filter_lock(void) {
    call_once(&filter_once, filter_init_mutex);
    if (mtx_lock(&filter_mutex) != thrd_success)
        abort();
}
static unsigned filter_nnp(void) {
    return current_filter ? atomic_load(&current_filter->nnp) : no_new_privs;
}
static void filter_set_nnp(void) {
    if (current_filter)
        atomic_store(&current_filter->nnp, 1);
    else
        no_new_privs = 1;
}
static void filter_put(struct filter_node *node) {
    while (node && node != &strict_policy && !--node->refs) {
        struct filter_node *prev = node->prev;
        free(node);
        node = prev;
    }
}
static void filter_reset(struct filter_task *task) {
    filter_put(task->head);
    task->head = NULL;
    task->tid = task->pending = 0;
    task->nnp = 0;
}
static int filter_enter(int tid) {
    unsigned slot = fl_thread_slot(tid, pid);
    if (!slot || current_filter)
        return -22;
    filter_lock();
    struct filter_task *task = &filter_tasks[slot];
    int rc = -22;
    if (tid == pid && !task->tid) {
        task->tid = tid;
        task->nnp = no_new_privs;
        rc = 0;
    } else if (tid != pid && task->tid == tid && task->pending) {
        task->pending = 0;
        rc = 0;
    }
    if (!rc)
        current_filter = task;
    mtx_unlock(&filter_mutex);
    return rc;
}
static void filter_leave(int *unused) {
    (void)unused;
    if (!current_filter)
        return;
    filter_lock();
    filter_reset(current_filter);
    current_filter = NULL;
    mtx_unlock(&filter_mutex);
}
// Register before thrd_create so TSYNC includes pending children.
static int filter_clone(int tid) {
    unsigned slot = fl_thread_slot(tid, pid);
    if (!current_filter || slot < 2)
        return -22;
    filter_lock();
    struct filter_task *dst = &filter_tasks[slot];
    if (dst->tid) {
        mtx_unlock(&filter_mutex);
        return -11;
    }
    struct filter_node *head = current_filter->head;
    if (head && head != &strict_policy)
        ++head->refs;
    dst->head = head;
    dst->nnp = filter_nnp();
    dst->tid = tid;
    dst->pending = 1;
    mtx_unlock(&filter_mutex);
    return 0;
}
static void filter_cancel_clone(int tid) {
    filter_lock();
    struct filter_task *task = &filter_tasks[fl_thread_slot(tid, pid)];
    if (task->pending && task->tid == tid)
        filter_reset(task);
    mtx_unlock(&filter_mutex);
}
static int filter_mode(void) {
    struct filter_node *head = current_filter ? atomic_load(&current_filter->head) : NULL;
    return !head ? 0 : head == &strict_policy ? 1 : 2;
}
static int filter_strict(void) {
    if (!current_filter && filter_enter(pid))
        return -22;
    filter_lock();
    int rc = filter_mode() == 2 ? -22 : 0;
    if (!rc)
        current_filter->head = &strict_policy;
    mtx_unlock(&filter_mutex);
    return rc;
}
static struct filter_node *filter_new(const struct fl_insn *p, unsigned len,
                                      unsigned log, struct filter_node *prev) {
    size_t bytes = len * sizeof *p;
    struct filter_node *n = malloc(sizeof *n + bytes);
    if (n) {
        n->refs = 1;
        n->prev = prev;
        n->cost = len + (prev ? prev->cost + 4 : 0);
        n->len = len;
        n->log = log;
        memcpy(n->program, p, bytes);
    }
    return n;
}
// Caller supplies a validated private copy. Refcounts are updated under
// filter_mutex. A live task can only gain descendants of its current head,
// so evaluation may follow the immutable chain without taking that mutex.
static int filter_install(const struct fl_insn *p, unsigned len, unsigned flags) {
    if (!len || len > FL_CBPF_MAX || (flags & ~23u))
        return -22;
    if (!current_filter && filter_enter(pid))
        return -22;
    filter_lock();
    struct filter_node *prev = current_filter->head;
    int rc = -22;
    if (prev == &strict_policy)
        goto done;
    rc = -12;
    if (prev && len + prev->cost + 4 > FILTER_PATH_LIMIT)
        goto done;
    if (flags & 1) {
        for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
            struct filter_task *task = &filter_tasks[i];
            struct filter_node *other = task->head;
            if (!task->tid || task == current_filter || !other)
                continue;
            struct filter_node *a = prev;
            while (a && a != other)
                a = a->prev;
            if (!a) {
                rc = flags & 16 ? -3 : task->tid;
                goto done;
            }
        }
    }
    struct filter_node *node = filter_new(p, len, !!(flags & 2), prev);
    if (!node)
        goto done;
    current_filter->head = node;
    if (flags & 1) {
        for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
            struct filter_task *task = &filter_tasks[i];
            if (!task->tid || task == current_filter)
                continue;
            ++node->refs;
            filter_put(task->head);
            if (filter_nnp())
                task->nnp = 1;
            task->head = node;
        }
    }
    rc = 0;
done:
    mtx_unlock(&filter_mutex);
    return rc;
}
static uint32_t filter_eval(const uint8_t data[64]) {
    uint32_t result = 0x7fff0000u; // ALLOW
    filter_log = 0;
    struct filter_node *head = current_filter ? atomic_load(&current_filter->head) : NULL;
    if (head == &strict_policy) {
        int32_t nr;
        memcpy(&nr, data, sizeof nr);
        return nr == FL_read || nr == FL_write || nr == FL_exit || nr == FL_rt_sigreturn
                   ? result : 0;
    }
    for (struct filter_node *n = head; n; n = n->prev) {
        uint32_t r = fl_bpf_run(n->program, n->len, data);
        // Signed action priority. Keep newest filter's data on a tie.
        if ((int32_t)(r & 0xffff0000u) < (int32_t)(result & 0xffff0000u)) {
            result = r;
            filter_log = n->log;
        }
    }
    return result;
}
static int filter_wants_log(void) { return filter_log; }

// Serialize only the forking task's chain. No pointer or supervisor
// handle crosses fork. The oldest filter is first for linear restore.
struct filter_image {
    unsigned strict, nnp;
    size_t bytes;
};
struct filter_record {
    unsigned len, log;
};
static int filter_save(zx_handle_t v, size_t *off, struct filter_image *out) {
    filter_lock();
    struct filter_node *head = current_filter ? atomic_load(&current_filter->head) : NULL;
    *out = (struct filter_image){head == &strict_policy, filter_nnp(), 0};
    mtx_unlock(&filter_mutex);
    if (!head || out->strict)
        return 0;
    for (struct filter_node *n = head; n; n = n->prev)
        out->bytes += sizeof(struct filter_record) + n->len * sizeof(struct fl_insn);
    if (*off > SIZE_MAX - out->bytes || zx_vmo_set_size(v, *off + out->bytes))
        return 1;
    *off += out->bytes;
    size_t pos = *off;
    for (struct filter_node *n = head; n; n = n->prev) {
        struct filter_record record = {n->len, n->log};
        size_t bytes = n->len * sizeof(struct fl_insn);
        pos -= sizeof record + bytes;
        if (zx_vmo_write(v, &record, pos, sizeof record) ||
            zx_vmo_write(v, n->program, pos + sizeof record, bytes))
            return 1;
    }
    return 0;
}
static int filter_restore(zx_handle_t v, size_t end, const struct filter_image *in) {
    if (in->nnp > 1 || in->strict > 1 || (in->strict && in->bytes) ||
        in->bytes > (FILTER_PATH_LIMIT + 1) * sizeof(struct fl_insn) || end < in->bytes)
        return 1;
    if (!current_filter && filter_enter(pid))
        return 1;
    if (current_filter != &filter_tasks[1] || current_filter->head)
        return 1;
    struct filter_node *head = NULL;
    for (size_t pos = end - in->bytes; pos < end;) {
        struct filter_record record;
        if (end - pos < sizeof record || zx_vmo_read(v, &record, pos, sizeof record) ||
            record.log > 1 || !record.len || record.len > FL_CBPF_MAX)
            goto fail;
        pos += sizeof record;
        size_t bytes = record.len * sizeof(struct fl_insn);
        if (bytes > end - pos || (head && head->cost + 4 + record.len > FILTER_PATH_LIMIT))
            goto fail;
        struct fl_insn *p = malloc(bytes);
        if (!p)
            goto fail;
        struct filter_node *n = NULL;
        if (!zx_vmo_read(v, p, pos, bytes) && !fl_bpf_validate(p, record.len))
            n = filter_new(p, record.len, record.log, head);
        free(p);
        if (!n)
            goto fail;
        head = n;
        pos += bytes;
    }
    current_filter->tid = pid;
    if (in->nnp)
        filter_set_nnp();
    current_filter->head = in->strict ? &strict_policy : head;
    return 0;
fail:
    filter_put(head);
    return 1;
}
