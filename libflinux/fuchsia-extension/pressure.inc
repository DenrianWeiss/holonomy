// SPDX-License-Identifier: GPL-2.0-only
#include "pressure.h"
#include "pids.h"
#include <threads.h>
extern zx_handle_t guest_pressure[MC_LEVELS];
static struct mc_sub {
    struct event_state *event;
    unsigned threshold, mode, group, serial, last, tree;
} mc_subs[64];
static int mc_running;
static zx_handle_t mc_change;
// Only the local subscribers require the fd table and cgroup notification
// lock. Writers hold the guest gate, the sampler may test this hint outside
// it. Recheck under the gate before touching any descriptor. The initial
// scan also covers a restored open description.
enum { MC_EVENT_WATCH = 1, MC_PSI_WATCH = 2 };
static _Atomic unsigned mc_interest = MC_PSI_WATCH;
static void mc_arm(unsigned kind) {
    atomic_fetch_or(&mc_interest, kind);
    if (mc_change)
        zx_object_signal(mc_change, 0, ZX_USER_SIGNAL_0);
}
static uint64_t mc_last_tick;
static unsigned mc_integrated_owner, mc_self, mc_process;
static int mc_current(void) {
    for (int i = MC_LEVELS - 1; i >= 0; --i)
        if (guest_pressure[i] && !zx_object_wait_one(guest_pressure[i],
                                                     ZX_EVENT_SIGNALED, 0, NULL))
            return i;
    return -ENODEV;
}
int guest_pressure_current_level(void) { return mc_current(); }
static struct psi_stats *mc_stats(unsigned tree, unsigned group, unsigned serial) {
    if (!tasks)
        return NULL;
    struct cg_group *g = guest_cgroup_group_ptr(tree ? tree : 1, group, serial);
    return g ? &g->psi : NULL;
}
int guest_psi_read_tree(unsigned tree, unsigned group, unsigned serial, char *text, size_t size) {
    if (!tasks || !guest_pressure[MC_NORMAL])
        return -ENODEV;
    unsigned owner = atomic_load(&tasks->psi.owner);
    if (!owner || owner >= FL_PID_LIMIT || !tasks->owner[owner] || tasks->proc[owner].zombie)
        return -ENODEV;
    struct psi_stats *stats = mc_stats(tree, group, serial);
    if (!stats)
        return -ENODEV;
    struct psi_snapshot snapshot;
    psi_stats_snapshot(stats, &snapshot);
    return psi_format(text, size, &snapshot);
}
int guest_psi_read(unsigned group, unsigned serial, char *text, size_t size) {
    return guest_psi_read_tree(1, group, serial, text, size);
}
static int mc_own_aggregator(void) {
    mc_self = mc_process;
    if (!tasks || !mc_self || mc_self >= FL_PID_LIMIT)
        return 0;
    unsigned owner = atomic_load(&tasks->psi.owner);
    if (owner && (owner >= FL_PID_LIMIT || !tasks->owner[owner] || tasks->proc[owner].zombie)) {
        atomic_compare_exchange_strong(&tasks->psi.owner, &owner, 0);
        owner = 0;
    }
    if (!owner)
        atomic_compare_exchange_strong(&tasks->psi.owner, &owner, mc_self);
    return atomic_load(&tasks->psi.owner) == mc_self;
}
static void mc_reset_counts(unsigned tree) {
    unsigned used = guest_cgroup_tree_used(tree);
    for (unsigned i = 0; i < (used ? used : 1); ++i) {
        struct cg_group *g = guest_cgroup_group_at(tree, i);
        if (!g || (i && !g->serial))
            continue;
        struct psi_stats *s = &g->psi;
        atomic_store(&s->nonidle, 0);
        atomic_store(&s->stalled, 0);
        atomic_store(&s->local_nonidle, 0);
        atomic_store(&s->local_stalled, 0);
        atomic_store(&s->expected, 0);
        atomic_store(&s->covered, 0);
    }
}
static void mc_accumulate_task(unsigned tree, unsigned id, uint64_t now) {
    uint64_t pair = tasks->owner[id];
    unsigned count = (unsigned)pair;
    if (!count || tasks->proc[id].zombie)
        return;
    struct psi_task_sample *sample = &tasks->psi.task[id];
    uint64_t stamp = atomic_load(&sample->stamp);
    int fresh = stamp && now >= stamp && now - stamp <= 250000000;
    unsigned sampled = fresh ? atomic_load(&sample->tasks) : 0;
    if (sampled > count)
        sampled = count;
    unsigned nonidle = fresh ? atomic_load(&sample->nonidle) : 0;
    unsigned stalled = fresh ? atomic_load(&sample->stalled) : 0;
    if (nonidle > sampled)
        nonidle = sampled;
    if (stalled > nonidle)
        stalled = nonidle;
    unsigned used = guest_cgroup_tree_used(tree);
    unsigned limit = used ? used : 1;
    unsigned group = guest_cgroup_tree_member(tree, id);
    int local = 1;
    for (unsigned depth = 0; depth < CG_GROUP_MAX && group < limit; ++depth) {
        struct cg_group *g = guest_cgroup_group_at(tree, group);
        if (!g || (group && !g->serial))
            break;
        struct psi_stats *s = &g->psi;
        atomic_fetch_add(&s->expected, count);
        atomic_fetch_add(&s->covered, sampled);
        atomic_fetch_add(&s->nonidle, nonidle);
        atomic_fetch_add(&s->stalled, stalled);
        if (local) {
            atomic_fetch_add(&s->local_nonidle, nonidle);
            atomic_fetch_add(&s->local_stalled, stalled);
            local = 0;
        }
        if (!group)
            break;
        group = g->parent;
    }
}
static void mc_integrate(uint64_t now, int pressure) {
    if (guest_psi_tree_lock(mc_self))
        return;
    if (mc_integrated_owner != mc_self) {
        mc_integrated_owner = mc_self;
        mc_last_tick = 0;
    }
    static const unsigned trees[] = {1, CG_TREE_V2};
    uint64_t delta = mc_last_tick && now > mc_last_tick ? now - mc_last_tick : 0;
    mc_last_tick = now;
    for (unsigned ti = 0; ti < sizeof trees / sizeof *trees; ++ti) {
        unsigned tree = trees[ti];
        if (ti && !guest_cgroup_tree_mounted(tree))
            continue;
        mc_reset_counts(tree);
        for (unsigned i = 0; i < (TASK_WORDS + 63) / 64; ++i)
            for (uint64_t groups = tasks->groups[i]; groups; groups &= groups - 1) {
                unsigned word = 64 * i + __builtin_ctzll(groups);
                for (uint64_t bits = tasks->bits[word]; bits; bits &= bits - 1)
                    mc_accumulate_task(tree, word * 64 + __builtin_ctzll(bits), now);
            }
        unsigned used = guest_cgroup_tree_used(tree);
        for (unsigned i = 0; i < (used ? used : 1); ++i) {
            struct cg_group *g = guest_cgroup_group_at(tree, i);
            if (!g || (i && !g->serial))
                continue;
            struct psi_stats *s = &g->psi;
            unsigned expected = atomic_load(&s->expected), covered = atomic_load(&s->covered);
            unsigned nonidle = atomic_load(&s->nonidle), stalled = atomic_load(&s->stalled);
            int some = pressure && stalled;
            int full = pressure && psi_full_state(expected, covered, nonidle, stalled);
            atomic_fetch_add(&s->sequence, 1);
            psi_stats_tick(s, now, delta, some, full);
            atomic_fetch_add(&s->sequence, 1);
        }
    }
    guest_psi_tree_unlock();
}
static void mc_detach(int fd) {
    if (handles[fd].file != &event_node || !(atomic_load(&mc_interest) & MC_EVENT_WATCH) ||
        poll_alias(fd) >= 0)
        return;
    unsigned remaining = 0;
    for (unsigned i = 0; i < 64; ++i) {
        if (mc_subs[i].event == handles[description(fd)].event_state)
            mc_subs[i].event = NULL;
        remaining |= mc_subs[i].event != NULL;
    }
    if (!remaining)
        atomic_fetch_and(&mc_interest, ~MC_EVENT_WATCH);
}
static void mc_notify(struct event_state *target) {
    FOR_OPEN_FD(int, fd, 0) {
        if (handles[fd].file != &event_node ||
            handles[description(fd)].event_state != target)
            continue;
        uint64_t n = atomic_load(&target->count);
        while (n != UINT64_MAX && !atomic_compare_exchange_weak(&target->count, &n, n + 1)) {}
        publish_event_state(fd);
        wake_event_sleepers(fd, 0);
        return;
    }
}
static unsigned mc_depth_tree(unsigned tree, unsigned group) {
    unsigned depth = 0, limit = guest_cgroup_tree_used(tree);
    while (group && group < limit && depth < CG_GROUP_MAX) {
        struct cg_group *g = guest_cgroup_group_at(tree, group);
        if (!g || g->parent >= limit || g->parent == group)
            break;
        group = g->parent;
        ++depth;
    }
    return depth;
}
static void mc_notify_tree_subscribers(unsigned tree, int level) {
    unsigned used = guest_cgroup_tree_used(tree);
    if (used > CG_GROUP_MAX)
        used = CG_GROUP_MAX;
    static unsigned short depths[CG_GROUP_MAX];
    static unsigned char signalled[CG_GROUP_MAX];
    unsigned max_depth = 0;
    for (unsigned i = 0; i < used; ++i) {
        depths[i] = (unsigned short)mc_depth_tree(tree, i);
        signalled[i] = 0;
        if (depths[i] > max_depth)
            max_depth = depths[i];
    }
    for (unsigned n = 0; n < 64; ++n) {
        struct mc_sub *sub = mc_subs + n;
        if (!sub->event || sub->threshold != MC_OOM_EVENT || (sub->tree ? sub->tree : 1) != tree)
            continue;
        int current = level == MC_OOM_EVENT ? MC_OOM_EVENT : MC_NORMAL;
        if (mc_trigger(sub->last, current, MC_OOM_EVENT))
            mc_notify(sub->event);
        sub->last = current;
    }
    for (unsigned depth = max_depth + 1; depth-- > 0;) {
        for (unsigned group = 0; group < used; ++group) {
            struct cg_group *g = guest_cgroup_group_at(tree, group);
            if (!g || depths[group] != depth || (group && !g->serial))
                continue;
            struct psi_stats *stats = &g->psi;
            unsigned direct = atomic_load(&stats->local_stalled);
            unsigned total_stall = atomic_load(&stats->stalled);
            for (unsigned n = 0; n < 64; ++n) {
                struct mc_sub *sub = mc_subs + n;
                if (!sub->event || sub->threshold == MC_OOM_EVENT || sub->group != group ||
                    sub->serial != g->serial || (sub->tree ? sub->tree : 1) != tree)
                    continue;
                int active = !group || (sub->mode == MC_LOCAL ? direct : total_stall);
                int current = active && level > MC_NORMAL ? level : MC_NORMAL;
                int ancestor = group && !direct;
                if (mc_deliver(sub->mode, ancestor, signalled[group]) &&
                    mc_trigger(sub->last, current, sub->threshold)) {
                    mc_notify(sub->event);
                    signalled[group] = 1;
                }
                sub->last = current;
            }
            if (group && signalled[group] && g->parent < used)
                signalled[g->parent] = 1;
        }
    }
}
static void mc_notify_subscribers(int level) {
    mc_notify_tree_subscribers(1, level);
    if (guest_cgroup_tree_mounted(CG_TREE_V2))
        mc_notify_tree_subscribers(CG_TREE_V2, level);
}
void guest_pressure_level_notify(unsigned tree, unsigned group, unsigned serial) {
    if (!tree)
        tree = 1;
    struct cg_group *g = guest_cgroup_group_ptr(tree, group, serial);
    unsigned level = g ? g->pressure_level : 0;
    if (!level)
        return;
    for (unsigned n = 0; n < 64; ++n) {
        struct mc_sub *sub = mc_subs + n;
        if (sub->event && sub->threshold == level && sub->group == group &&
            sub->serial == serial && (sub->tree ? sub->tree : 1) == tree) {
            mc_notify(sub->event);
            sub->last = level;
        }
    }
}
static int mc_global_psi(const char *path) {
    return !strcmp(path, "/proc/pressure/memory") ||
           !strcmp(path, "/proc/pressure/cpu") || !strcmp(path, "/proc/pressure/io");
}
static int mc_psi_name(const char *path) {
    size_t n = strlen(path);
    static const char suffix[] = "/memory.pressure";
    return mc_global_psi(path) ||
           (n >= sizeof suffix - 1 && !strcmp(path + n - (sizeof suffix - 1), suffix));
}
static void mc_update_watchers(void) {
    uint64_t now = zx_clock_get_monotonic();
    int active = 0;
    FOR_OPEN_FD(unsigned, fd, 0) {
        if (description(fd) != fd || !proc_mount_node(handles[fd].file))
            continue;
        struct proc_mount_open *o = (struct proc_mount_open *)handles[fd].file;
        if (o->psi_active != 1)
            continue;
        struct psi_stats *stats = mc_stats(o->cg_tree ? o->cg_tree : 1, o->psi.group, o->psi.serial);
        int fire = 1;
        if (stats) {
            active = 1;
            struct psi_snapshot snapshot;
            psi_stats_snapshot(stats, &snapshot);
            fire = psi_trigger_update(&o->psi, now, snapshot.total[o->psi.full]);
        } else
            o->psi_active = 2;
        if (fire)
            zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_0);
    }
    // Resolve dup, leader replacement and last-close from the current fd
    // table. A closed or stale trigger costs at most one extra scan.
    if (!active)
        atomic_fetch_and(&mc_interest, ~MC_PSI_WATCH);
}
static int mc_monitor(void *arg) {
    (void)arg;
    zx_wait_item_t levels[MC_LEVELS];
    unsigned id[MC_LEVELS], count = 0;
    for (unsigned i = 0; i < MC_LEVELS; ++i)
        if (guest_pressure[i]) {
            id[count] = i;
            levels[count++] = (zx_wait_item_t){guest_pressure[i], ZX_EVENT_SIGNALED, 0};
        }
    int changed = 1;
    for (;;) {
        // Clear before reading the interest mask. An attach racing our
        // scan is either observed here or leaves a wake for wait_many.
        if (changed)
            zx_object_signal(mc_change, ZX_USER_SIGNAL_0, 0);
        uint64_t now = zx_clock_get_monotonic();
        // Sample the system events together. Use the same observation to
        // choose the highest level, account PSI and arm the next change.
        zx_wait_item_t wait[MC_LEVELS + 1] = {{mc_change, ZX_USER_SIGNAL_0, 0}};
        unsigned n = 1;
        int level = -ENODEV, pressure = 0;
        int ready = !zx_object_wait_many(levels, count, 0);
        for (unsigned j = 0; j < count; ++j) {
            if (ready && (levels[j].pending & ZX_EVENT_SIGNALED)) {
                level = id[j];
                pressure |= level >= MC_LOW && level <= MC_CRITICAL;
            } else {
                wait[n++] = (zx_wait_item_t){levels[j].handle, ZX_EVENT_SIGNALED, 0};
            }
        }
        guest_pressure_sample(pressure, mc_process);
        guest_cgroup_freeze_poll();
        if (mc_own_aggregator())
            mc_integrate(now, pressure);
        if (atomic_load(&mc_interest)) {
            lock_guest();
            unsigned interest = atomic_load(&mc_interest);
            if (interest && !guest_psi_tree_lock(mc_self)) {
                if (interest & MC_EVENT_WATCH)
                    mc_notify_subscribers(level);
                if (interest & MC_PSI_WATCH)
                    mc_update_watchers();
                guest_psi_tree_unlock();
            }
            unlock_guest();
        }
        int status = zx_object_wait_many(wait, n, zx_deadline_after(pressure ? 10000000 : 1000000000));
        changed = !status && (wait[0].pending & ZX_USER_SIGNAL_0);
    }
}
int guest_pressure_start(unsigned process) {
    if (mc_running)
        return 0;
    if (!tasks || !guest_pressure[MC_NORMAL] || !process || process >= FL_PID_LIMIT)
        return -ENODEV;
    mc_process = process;
    if (zx_event_create(0, &mc_change))
        return -ENOMEM;
    thrd_t thread;
    mc_running = 1;
    if (thrd_create(&thread, mc_monitor, NULL) != thrd_success) {
        mc_running = 0;
        zx_handle_close(mc_change);
        mc_change = 0;
        return -EAGAIN;
    }
    thrd_detach(thread);
    return 0;
}
static int mc_psi_attach(unsigned fd, struct proc_mount_open *o, char *text) {
    if (o->psi_active)
        return -EBUSY;
    int full;
    uint64_t threshold, window;
    int rc = psi_parse_trigger(text, guest_pressure_capable(), &full, &threshold, &window);
    if (rc)
        return rc;
    unsigned group = 0, serial = 0, tree = 1;
    if (!mc_global_psi(o->name)) {
        struct cg_req req = {.action = CG_LOOKUP, .inode = o->cg_inode};
        rc = guest_cgroup(o->name, &req);
        if (rc)
            return rc;
        group = req.group;
        serial = req.serial;
        tree = req.tree ? req.tree : 1;
    }
    o->cg_tree = tree;
    struct psi_stats *stats = mc_stats(tree, group, serial);
    if (!stats)
        return -ENODEV;
    char check[256];
    rc = guest_psi_read_tree(tree, group, serial, check, sizeof check);
    if (rc < 0)
        return rc;
    // If the initial monitor could not start, a different process may
    // still be publishing totals. Do not accept an unserviceable trigger.
    rc = guest_pressure_start(mc_process);
    if (rc)
        return rc;
    struct psi_snapshot snapshot;
    psi_stats_snapshot(stats, &snapshot);
    psi_trigger_init(&o->psi, group, serial, full, threshold, window,
                     zx_clock_get_monotonic(), snapshot.total[full]);
    zx_object_signal(handles[description(fd)].event, ZX_USER_SIGNAL_0, 0);
    o->psi_active = 1;
    mc_arm(MC_PSI_WATCH);
    return 0;
}
static int mc_subscribe(char *text) {
    unsigned ev, ctl, level, mode;
    int rc = mc_parse_mode(text, &ev, &ctl, &level, &mode);
    if (rc)
        return rc;
    const struct file *f = by_fd(ctl);
    if (!f || !by_fd(ev))
        return -EBADF;
    if (by_fd(ev) != &event_node || !proc_mount_node(f))
        return -EINVAL;
    size_t n = strlen(f->path);
    const char *suffix = level == MC_OOM_EVENT ? "/memory.oom_control" : "/memory.pressure_level";
    size_t len = strlen(suffix);
    if (n < len || strcmp(f->path + n - len, suffix))
        return -EINVAL;
    if ((handles[description(ctl)].flags & (0x200000 | 3)) == 1 ||
        (handles[description(ctl)].flags & 0x200000))
        return -EACCES;
    struct cg_req check = {.action = CG_LOOKUP, .access = 4,
                           .inode = ((struct proc_mount_open *)f)->cg_inode};
    rc = guest_cgroup(f->path, &check);
    if (rc)
        return rc;
    if (!guest_pressure[level] || !guest_pressure[MC_NORMAL])
        return -ENODEV;
    unsigned i = 0;
    while (i < 64 && mc_subs[i].event)
        ++i;
    if (i == 64)
        return -ENOSPC;
    rc = guest_pressure_start(mc_process);
    if (rc)
        return rc;
    mc_subs[i] = (struct mc_sub){.event = handles[description(ev)].event_state, .threshold = level,
                                 .mode = mode, .group = check.group, .serial = check.serial,
                                 .last = MC_NORMAL, .tree = check.tree ? check.tree : 1};
    mc_arm(MC_EVENT_WATCH);
    return 0;
}
