// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 fs/proc/{array,base,task_mmu}.c. Called under the guest gate.
// The supervisor's own threads, addresses, handles and fd table stay private.
struct proc_io {
    _Atomic uint64_t chars[2], calls[2];
};
static struct proc_io proc_io[FL_THREAD_SLOTS]; // slot zero is the whole process
static uint64_t proc_started[FL_THREAD_SLOTS];
static _Atomic unsigned char proc_named[FL_THREAD_SLOTS];
static struct {
    uint64_t generation;
    char pending[16];
    int valid;
} proc_names[FL_THREAD_SLOTS];

static void proc_comm_retire(unsigned slot) {
    ++proc_names[slot].generation;
    proc_names[slot].valid = 0;
    atomic_store(&proc_named[slot], 0);
}

static void proc_comm_bind(unsigned slot, zx_handle_t thread) {
    atomic_store(&proc_named[slot], 0);
    if (proc_names[slot].valid) {
        const char *name = proc_names[slot].pending;
        if (!zx_object_set_property(thread, ZX_PROP_NAME, name, strlen(name))) {
            atomic_store(&proc_named[slot], 1);
            proc_names[slot].valid = 0;
        }
    }
}

static void proc_task_comm(unsigned slot, char comm[16]) {
    const char *name = exe_path ? strrchr(exe_path, '/') : NULL;
    name = name ? name + 1 : exe_path ? exe_path : "";
    char explicit_name[ZX_MAX_NAME_LEN] = {0};
    zx_handle_t thread = atomic_load(&restricted[slot].thread);
    if (thread && atomic_load(&proc_named[slot]) &&
        !zx_object_get_property(thread, ZX_PROP_NAME, explicit_name, sizeof explicit_name))
        name = explicit_name;
    else if (proc_names[slot].valid)
        name = proc_names[slot].pending;
    size_t len = strnlen(name, 15);
    memcpy(comm, name, len);
    comm[len] = 0;
}

static void proc_io_result(unsigned slot, long nr, long result) {
    int op;
    switch (nr) {
    case FL_read: case FL_pread64: case FL_readv: case FL_preadv: case FL_preadv2:
        op = 0;
        break;
    case FL_write: case FL_pwrite64: case FL_writev: case FL_pwritev: case FL_pwritev2:
        op = 1;
        break;
    case FL_sendfile: case FL_copy_file_range: case FL_splice:
        op = 2;
        break;
    default:
        return;
    }
    for (unsigned i = 0; i < 2; ++i) {
        if (op < 2 && (unsigned)op != i)
            continue;
        struct proc_io *io = &proc_io[slot];
        atomic_fetch_add_explicit(&io->calls[i], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&proc_io[0].calls[i], 1, memory_order_relaxed);
        if (result > 0) {
            atomic_fetch_add_explicit(&io->chars[i], result, memory_order_relaxed);
            atomic_fetch_add_explicit(&proc_io[0].chars[i], result, memory_order_relaxed);
        }
    }
}

static void proc_task_depart(unsigned tid) {
    unsigned slot = fl_thread_slot(tid, pid);
    if (!slot)
        return;
    proc_started[slot] = 0;
    for (unsigned i = 0; i < 2; ++i)
        proc_io[slot].calls[i] = proc_io[slot].chars[i] = 0;
    // Reassign children when their spawning worker leaves, before its TID
    // can be reused. Ordinary wait4 still covers the entire process.
    if (direct_children) {
        unsigned adopter = (unsigned)pid;
        for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
            if (i != slot && signals[i].live) {
                adopter = i == 1 ? (unsigned)pid : FIRST_TID + i - 2;
                break;
            }
        }
        for (int c = next_child(2); c < FL_PID_LIMIT; c = next_child(c + 1))
            if (child_owner[c] == tid)
                child_owner[c] = adopter;
    }
}

unsigned proc_task_ids(unsigned *ids, unsigned capacity) {
    unsigned n = 0;
    if (!ids)
        return 0;
    for (unsigned i = 1; i < FL_THREAD_SLOTS && n < capacity; ++i)
        if (signals[i].live)
            ids[n++] = i == 1 ? (unsigned)pid : FIRST_TID + i - 2;
    return n;
}

struct proc_pages {
    uint64_t total, resident, shared, text, data;
};
// Seed the initial /proc publication from the number of restored segments.
// VMARs may have merged/split them. Only the allocation size is predicted,
// never the actual mapping count, residency or permissions.
static size_t proc_map_hint = 512;
static void proc_seed_map_count(size_t count) {
    proc_map_hint = count >= 16384 - 64 ? 16384 : count + 64;
}
static int proc_page_sample(struct proc_pages *pages, int remote) {
    // Match the five address spaces used for /proc/self/maps. A process
    // wide ZX_INFO_TASK_STATS would also include the compatibility layer.
    const zx_handle_t regions[] = {guest_code_region(0), guest_code_region(1),
                                   guest_code_region(2), guest_arena(), guest_low_arena()};
    zx_info_vmar_t areas[5] = {0};
    for (unsigned i = 0; i < 5; ++i) {
        if (!regions[i])
            continue;
        if (regions[i] == zx_vmar_root_self() ||
            zx_object_get_info(regions[i], ZX_INFO_VMAR, &areas[i], sizeof areas[i], NULL, NULL))
            return -5;
    }
    struct snapshot_storage view __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count = 0;
    // A cross-process /proc reader only sees a periodic summary. Hold
    // guest VMAR references across the expensive residency query, so
    // unrelated binder reads and wakeups can run while it is in flight.
    // All supervisor tables, including VMA labels, remain gate-protected.
    // Startup and synchronous self queries retain the original atomic walk.
    int rc = 1;
    if (remote) {
        zx_handle_t pins[5] = {0};
        unsigned i;
        for (i = 0; i < 5; ++i)
            if (regions[i] && zx_handle_duplicate(regions[i], ZX_RIGHT_SAME_RIGHTS, &pins[i]))
                break;
        if (i == 5) {
            size_t hint = proc_map_hint;
            unlock_guest();
            rc = snapshot_vmars(&view, &count, pins, 5, hint);
            lock_guest();
        }
        for (i = 0; i < 5; ++i)
            if (pins[i])
                zx_handle_close(pins[i]);
        if (regions[0] != guest_code_region(0) || regions[1] != guest_code_region(1) ||
            regions[2] != guest_code_region(2) || regions[3] != guest_arena() ||
            regions[4] != guest_low_arena())
            return proc_page_sample(pages, 0);
    } else {
        rc = snapshot_vmars(&view, &count, regions, 5, proc_map_hint);
    }
    if (!rc)
        proc_seed_map_count(count);
    else if (snapshot_maps(&view, &count))
        return -12;
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &view.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || !m->size || m->size > UINTPTR_MAX - m->base)
            continue;
        for (unsigned a = 0; a < 5; ++a) {
            if (m->base < areas[a].base || m->base - areas[a].base >= areas[a].len ||
                m->size > areas[a].len - (m->base - areas[a].base))
                continue;
            uint64_t n = m->size / 4096;
            uint64_t resident = m->u.mapping.committed_bytes / 4096;
            if (resident > n)
                resident = n;
            pages->total += n;
            pages->resident += resident;
            struct guest_vma_info v = {0};
            if (a >= 3)
                guest_vma_lookup(m->base, &v);
            if (a < 2 || v.file || v.shared)
                pages->shared += resident;
            if (!a && (m->u.mapping.mmu_flags & ZX_VM_PERM_EXECUTE))
                pages->text += n;
            if (a == 2 || ((m->u.mapping.mmu_flags & ZX_VM_PERM_WRITE) && !v.shared))
                pages->data += n;
            break;
        }
    }
    return 0;
}

static int proc_task_pages(struct proc_pages *pages) {
    return proc_page_sample(pages, 0);
}

static int proc_task_children(unsigned tid, char *buf, size_t capacity) {
    size_t used = 0;
    if (direct_children) {
        for (int c = next_child(2); c < FL_PID_LIMIT; c = next_child(c + 1)) {
            if (child_owner[c] != tid)
                continue;
            int n = snprintf(buf + used, capacity - used, "%d ", c);
            if (n < 0 || (size_t)n >= capacity - used)
                return -75;
            used += n;
        }
    }
    return (int)used;
}

static int proc_stat_format(char *buf, size_t capacity, unsigned tid, const char *comm,
                            char state, int parent, int pg, int sid, uint64_t ticks,
                            int nice, unsigned nthreads, uint64_t started, uint64_t total,
                            uint64_t resident, uint64_t rsslim, uint64_t pending,
                            uint64_t blocked_mask, unsigned exit_signal, unsigned cpu) {
    return snprintf(buf, capacity,
        "%u (%s) %c %d %d %d 0 -1 0 0 0 0 0 "
        "%lu 0 0 0 %d %d %u 0 %lu %lu %lu %lu "
        "0 0 0 0 0 %lu %lu 0 0 0 0 0 %u %u "
        "0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        tid, comm, state, parent, pg, sid, (unsigned long)ticks, 20 + nice, nice, nthreads,
        (unsigned long)(started / itimer_tick),
        (unsigned long)(total * 4096), (unsigned long)resident, (unsigned long)rsslim,
        (unsigned long)(pending & 0x7fffffffu), (unsigned long)(blocked_mask & 0x7fffffffu),
        exit_signal, cpu);
}

#include "proc-comm.h"

int proc_comm_path(const char *path, struct proc_comm_ref *ref) {
    if (!path || strncmp(path, "/proc/", 6))
        return 0;
    *ref = (struct proc_comm_ref){0};
    const char *p = path + 6;
    if (!strncmp(p, "self", 4)) {
        p += 4;
        ref->id = ref->tid = pid;
        ref->own = 1;
    } else if (!strncmp(p, "thread-self", 11)) {
        p += 11;
        ref->id = pid;
        ref->tid = fl_signal_reader();
        ref->own = ref->tid_node = 1;
    } else {
        ref->id = ref->tid = proc_task_number(&p);
        if (!ref->id)
            return 0;
        ref->own = ref->id == (unsigned)pid;
    }
    if (ref->id >= FL_PID_LIMIT) {
        if (!fl_thread_slot(ref->id, pid))
            return 0;
        ref->id = pid;
        ref->own = ref->tid_node = 1;
    }
    if (!ref->tid_node && !strncmp(p, "/task/", 6)) {
        p += 6;
        ref->tid = proc_task_number(&p);
        if (!ref->tid)
            return 0;
        ref->tid_node = 1;
    }
    if (strcmp(p, "/comm"))
        return 0;
    ref->generation = ref->own ? proc_names[fl_thread_slot(ref->tid, pid)].generation
                               : fl_session_generation(ref->id);
    return 1;
}

#include "proc-public.inc"

int proc_comm_owner(unsigned id, unsigned *uid, unsigned *gid) {
    if (id == (unsigned)pid) {
        *uid = cred.uid;
        *gid = cred.gid;
        return 0;
    }
    struct proc_summary s;
    unsigned threads;
    int rc = proc_summary_read(id, &s, &threads);
    if (!rc) {
        *uid = s.uid[1];
        *gid = s.gid[1];
    }
    return rc;
}

static unsigned proc_comm_slot(const struct proc_comm_ref *ref) {
    unsigned slot = fl_thread_slot(ref->tid, pid);
    return slot && live_tid(ref->tid) && proc_names[slot].generation == ref->generation ? slot : 0;
}

int proc_comm_read(const struct proc_comm_ref *ref, char *buf, size_t capacity) {
    if (!ref->own) {
        int n = proc_public_text(ref->id, "/comm", buf, capacity);
        return ref->generation == fl_session_generation(ref->id) ? n : -3;
    }
    unsigned slot = proc_comm_slot(ref);
    if (!slot)
        return -3;
    char comm[16];
    proc_task_comm(slot, comm);
    int n = snprintf(buf, capacity, "%s\n", comm);
    return n < 0 || (size_t)n >= capacity ? -75 : n;
}

long proc_comm_write(const struct proc_comm_ref *ref, unsigned open_flags, const void *source, size_t count) {
    if ((open_flags & 0x200000) || !(open_flags & 3))
        return -9;
    if (!ref->own || ref->id != (unsigned)pid)
        return -22;
    unsigned slot = proc_comm_slot(ref);
    if (!slot)
        return -3;
    char comm[16] = {0};
    size_t length = count < 15 ? count : 15;
    if (length && __arch_copy_from_user(comm, source, length))
        return -14;
    zx_handle_t thread = atomic_load(&restricted[slot].thread);
    if (!thread) {
        memcpy(proc_names[slot].pending, comm, sizeof comm);
        proc_names[slot].valid = 1;
        return (long)count;
    }
    if (zx_object_set_property(thread, ZX_PROP_NAME, comm, strnlen(comm, sizeof comm)))
        return -5;
    proc_names[slot].valid = 0;
    atomic_store(&proc_named[slot], 1);
    if (ref->tid == (unsigned)pid)
        proc_publish(0);
    return (long)count;
}

static int proc_task_stat(unsigned tid, unsigned slot, int group, const char *comm,
                          char *buf, size_t capacity) {
    struct proc_pages pages = {0};
    int rc = proc_task_pages(&pages);
    if (rc)
        return rc;
    int sid, pg;
    if (fl_session_query(pid, &sid, &pg))
        return -3;
    unsigned nthreads = 0;
    int64_t cpu = group ? retired_cpu : 0;
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        if (!signals[i].live)
            continue;
        ++nthreads;
        if (group || i == slot) {
            int64_t t = itimer_runtime(i);
            if (t > 0)
                cpu = itimer_add(cpu, t);
        }
    }
    zx_handle_t h = atomic_load(&restricted[slot].thread);
    zx_info_thread_t info = {0};
    zx_info_thread_stats_t stats = {0};
    char state = 'R';
    if (h && !zx_object_get_info(h, ZX_INFO_THREAD, &info, sizeof info, NULL, NULL)) {
        switch (ZX_THREAD_STATE_BASIC(info.state)) {
        case ZX_THREAD_STATE_SUSPENDED: state = 'T'; break;
        case ZX_THREAD_STATE_BLOCKED: state = 'S'; break;
        case ZX_THREAD_STATE_DYING: case ZX_THREAD_STATE_DEAD: state = 'Z'; break;
        }
    }
    if (!h || zx_object_get_info(h, ZX_INFO_THREAD_STATS, &stats, sizeof stats, NULL, NULL) ||
        stats.last_scheduled_cpu == UINT32_MAX)
        stats.last_scheduled_cpu = 0;
    // ARM64 exports USER_HZ=100. Zircon does not split user/system time.
    // Preserve total runtime in field 14 and leave address fields redacted.
    return proc_stat_format(buf, capacity, tid, comm, state, fl_session_parent(), pg, sid,
                            cpu / itimer_tick, cred.nice, nthreads, proc_started[slot],
                            pages.total, pages.resident, limits[5][0],
                            signals[slot].queued, signals[slot].mask,
                            slot == 1 ? 17u : 0u, stats.last_scheduled_cpu);
}

int proc_task_text(const char *path, char *buf, size_t capacity) {
    if (!path || strncmp(path, "/proc/", 6))
        return -2;
    if (!buf || !capacity)
        return -75;
    const char *p = path + 6;
    unsigned tid = pid;
    int group = 1;
    if (!strncmp(p, "self/", 5))
        p += 4;
    else if (!strncmp(p, "thread-self/", 12)) {
        p += 11;
        tid = fl_signal_reader();
        group = 0;
    } else {
        tid = proc_task_number(&p);
        group = tid == (unsigned)pid;
        if (!group && tid && tid < FL_PID_LIMIT)
            return proc_public_text(tid, p, buf, capacity);
    }
    if (!tid || !live_tid(tid))
        return -2;
    if (group && !strncmp(p, "/task/", 6)) {
        p += 6;
        tid = proc_task_number(&p);
        group = 0;
        if (!tid || !live_tid(tid))
            return -2;
    }
    unsigned slot = fl_thread_slot(tid, pid);
    int n;
    if (!strcmp(p, "/stat") || !strcmp(p, "/comm")) {
        char comm[16];
        proc_task_comm(slot, comm);
        n = p[1] == 's' ? proc_task_stat(tid, slot, group, comm, buf, capacity)
                        : snprintf(buf, capacity, "%s\n", comm);
    } else if (!strcmp(p, "/statm")) {
        struct proc_pages pages = {0};
        int rc = proc_task_pages(&pages);
        if (rc)
            return rc;
        n = snprintf(buf, capacity, "%lu %lu %lu %lu 0 %lu 0\n",
            (unsigned long)pages.total, (unsigned long)pages.resident, (unsigned long)pages.shared,
            (unsigned long)pages.text, (unsigned long)pages.data);
    } else if (!strcmp(p, "/io")) {
        struct proc_io *v = &proc_io[group ? 0 : slot];
        // rchar/wchar are transferred bytes. No block attribution is
        // available for VMO-backed IO, so leave storage counters at zero.
        n = snprintf(buf, capacity, "rchar: %lu\nwchar: %lu\nsyscr: %lu\nsyscw: %lu\n"
            "read_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n",
            (unsigned long)atomic_load(&v->chars[0]), (unsigned long)atomic_load(&v->chars[1]),
            (unsigned long)atomic_load(&v->calls[0]), (unsigned long)atomic_load(&v->calls[1]));
    } else if (!strcmp(p, "/schedstat")) {
        zx_handle_t h = atomic_load(&restricted[slot].thread);
        zx_info_task_runtime_t v = {0};
        if (!h || zx_object_get_info(h, ZX_INFO_TASK_RUNTIME, &v, sizeof v, NULL, NULL))
            return -5;
        n = snprintf(buf, capacity, "%lu %lu 0\n", (unsigned long)v.cpu_time, (unsigned long)v.queue_time);
    } else if (!strcmp(p, "/children") && !group) {
        n = proc_task_children(tid, buf, capacity);
    } else if (!strcmp(p, "/status")) {
        n = guest_task_status_tid(tid, buf, capacity, 0);
    } else if (!strcmp(p, "/limits")) {
        n = guest_task_limits(buf, capacity, 0);
    } else {
        return -2;
    }
    return n >= 0 && (size_t)n >= capacity ? -75 : n;
}
