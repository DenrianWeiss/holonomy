// SPDX-License-Identifier: GPL-2.0-only
// Linux kernel/cgroup/cgroup.c + hierarchy tree stored in fixed shared VMO slots.
// Boot-wide hierarchies. Never copy user memory or wait for an IPC response under
// the tree lock. Process release is lock-free.
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sched.h>
#include "pids.h"

#define CG_INODE_SHIFT 8u

struct cg_tree {
    _Atomic unsigned *mounted, *member;
    unsigned *used, *serial;
    struct cg_group *groups;
    unsigned capacity, tree_id, kind;
};

static unsigned cg_ctrl_for_tree(unsigned tree) {
    static const unsigned kinds[4] = {CG_CTRL_PIDS, CG_CTRL_MEMORY, CG_CTRL_CPUSET, CG_CTRL_CPU};
    if (tree < 4)
        return kinds[tree];
    static const unsigned extra_kinds[6] = {
        CG_CTRL_BLKIO, CG_CTRL_FREEZER, CG_CTRL_WORKSET, CG_CTRL_DEVICES, CG_CTRL_STUNE, CG_CTRL_COUNT
    };
    return tree - 4 < 6 ? extra_kinds[tree - 4] : CG_CTRL_COUNT;
}

static unsigned cg_tree_for_ctrl(unsigned ctrl) {
    static const unsigned trees[CG_CTRL_COUNT] = {0, 1, 3, 2, 4, 5, 6, 7, 8};
    return ctrl < CG_CTRL_COUNT ? trees[ctrl] : CG_TREE_V2;
}

static struct cg_tree cg_tree_view(unsigned tree) {
    struct cg_tree v = {0};
    if (!tasks)
        return v;
    v.tree_id = tree;
    v.kind = cg_ctrl_for_tree(tree);
    if (tree < 4) {
        struct cg_state *s = tree == 0 ? &tasks->pids : tree == 1 ? &tasks->memory :
                             tree == 2 ? &tasks->cpuset : &tasks->cpu;
        v.mounted = &s->mounted;
        v.member = s->member;
        v.used = &s->used;
        v.serial = &s->serial;
        v.groups = s->groups;
        v.capacity = CG_GROUP_MAX;
    } else if (tree < CG_TREE_COUNT) {
        unsigned e = tree - 4;
        struct cg_extra_hier *h = &tasks->pids.extra.trees[e];
        v.mounted = &h->mounted;
        v.member = h->member;
        v.used = &h->used;
        v.serial = &h->serial;
        v.groups = tasks->pids.extra.groups[e];
        v.capacity = CG_EXTRA_GROUP_MAX;
    }
    return v;
}

int guest_cgroup_tree_mounted(unsigned tree) {
    return tasks && tree < CG_TREE_COUNT && cg_tree_view(tree).mounted &&
           atomic_load(cg_tree_view(tree).mounted);
}

unsigned guest_cgroup_tree_member(unsigned tree, unsigned id) {
    if (!tasks || id >= FL_PID_LIMIT || tree >= CG_TREE_COUNT)
        return 0;
    struct cg_tree v = cg_tree_view(tree);
    return v.mounted && atomic_load(v.mounted) ? atomic_load(&v.member[id]) : 0;
}

unsigned guest_cgroup_tree_used(unsigned tree) {
    if (!tasks || tree >= CG_TREE_COUNT)
        return 0;
    struct cg_tree v = cg_tree_view(tree);
    unsigned used = *v.used;
    return used < v.capacity ? used : v.capacity;
}

struct cg_group *guest_cgroup_group_at(unsigned tree, unsigned index) {
    if (!tasks || tree >= CG_TREE_COUNT)
        return 0;
    struct cg_tree v = cg_tree_view(tree);
    return v.groups && index < v.capacity ? &v.groups[index] : 0;
}

struct cg_group *guest_cgroup_group_ptr(unsigned tree, unsigned group, unsigned serial) {
    if (!tasks || tree >= CG_TREE_COUNT)
        return 0;
    struct cg_tree v = cg_tree_view(tree);
    if (!v.groups || group >= v.capacity)
        return 0;
    struct cg_group *g = &v.groups[group];
    if (!group)
        return !serial || g->serial == serial ? g : 0;
    if (!g->serial || g->serial != serial || group >= *v.used || !*v.mounted)
        return 0;
    return g;
}

int guest_memory_mounted(void) {
    return tasks && tasks->memory.mounted;
}
int guest_pids_mounted(void) {
    return tasks && tasks->pids.mounted;
}
static int cg_enter(void) {
    if (!tasks)
        return -ENODEV;
    for (unsigned i = 0; i < 2000000u; ++i) {
        unsigned empty = 0;
        if (atomic_compare_exchange_strong(&tasks->pids.holder, &empty, (unsigned)pid))
            return 0;
        if (i < 4096)
            sched_yield();
    }
    return -EAGAIN;
}
static void cg_leave(void) {
    if (tasks)
        tasks->pids.holder = 0;
}
int guest_psi_tree_lock(unsigned owner) {
    for (unsigned i = 0; i < 4096; ++i) {
        unsigned empty = 0;
        if (atomic_compare_exchange_strong(&tasks->pids.holder, &empty, owner))
            return 0;
        sched_yield();
    }
    return -EAGAIN;
}
void guest_psi_tree_unlock(void) { cg_leave(); }

static int cg_access(const struct cg_node *n, unsigned mask) {
    unsigned shift = cred.uid == n->uid ? 6 :
        cred.gid == n->gid || guest_supplementary_group(n->gid) ? 3 : 0;
    return !(mask & ~(n->mode >> shift)) || (cred.effective & (1UL << 1)) ? 0 : -EACCES;
}

// Count tasks from the same live bitmap used by RLIMIT_NPROC.
static int cg_count(struct cg_tree *c, unsigned group, int recursive, char *text, size_t size,
                    uint64_t *resident) {
    unsigned count = 0;
    for (unsigned i = 0; i < (TASK_WORDS + 63) / 64; ++i)
        for (uint64_t groups = tasks->groups[i]; groups; groups &= groups - 1) {
            unsigned word = 64 * i + __builtin_ctzll(groups);
            for (uint64_t bits = tasks->bits[word]; bits; bits &= bits - 1) {
                unsigned id = word * 64 + __builtin_ctzll(bits);
                if (id >= FL_PID_LIMIT || group >= c->capacity)
                    continue;
                unsigned g = atomic_load(&c->member[id]), n = (unsigned)tasks->owner[id];
                if (recursive)
                    for (unsigned depth = 0; g && g != group && g < c->capacity &&
                         depth < CG_GROUP_MAX; ++depth)
                        g = c->groups[g].parent;
                if (g != group || !n)
                    continue;
                if (resident) {
                    struct proc_slot *slot = tasks->proc + id;
                    unsigned seq = slot->sequence;
                    slot->refresh = 1;
                    if (seq && !(seq & 1) && !slot->zombie) {
                        uint64_t pages = slot->words[offsetof(struct proc_summary, pages[1]) / 8];
                        if (seq == slot->sequence)
                            *resident += pages * 4096;
                    }
                } else if (!text)
                    count += n;
                else if (!tasks->proc[id].zombie) {
                    int len = snprintf(text + count, size > count ? size - count : 0, "%u\n", id);
                    if (len < 0 || (size_t)len >= (size > count ? size - count : 0))
                        return -EOVERFLOW;
                    count += len;
                }
            }
        }
    return count;
}

#include "cpu-group.inc"

static int cg_blocked(unsigned tree) {
    struct cg_tree c = cg_tree_view(tree);
    unsigned own = c.member[pid];
    if (own >= c.capacity)
        return 0;
    for (unsigned id = own; id; id = c.groups[id].parent) {
        struct cg_group *g = c.groups + id;
        // VOL_AL00 kernel/cgroup/pids.c pids_try_charge updates the
        // watermark at each accepted level, before checking its parent.
        unsigned next = 1 + cg_count(&c, id, 1, NULL, 0, NULL);
        if (g->denied || next > g->max) {
            ++c.groups[own].events;
            return 1;
        }
        if (next > g->peak)
            g->peak = next;
    }
    return 0;
}

// ---- Freezer: shared desired-freeze state + process-local Zircon suspend tokens ----
#ifdef FL_CPU_UNIT
static int (*cg_freeze_test_hook)(unsigned id, int freeze);
#endif
void cg_set_freeze_test_hook(int (*hook)(unsigned id, int freeze)) {
#ifdef FL_CPU_UNIT
    cg_freeze_test_hook = hook;
#else
    (void)hook;
#endif
}
static unsigned (*cg_handle_provider)(unsigned id);
void guest_cgroup_set_handle_provider(unsigned (*provider)(unsigned id)) {
    cg_handle_provider = provider;
}
__attribute__((weak)) unsigned guest_cgroup_process_handle(unsigned id) {
    return cg_handle_provider ? cg_handle_provider(id) : 0;
}

static int cg_v1_group_frozen(const struct cg_tree *ft, unsigned group) {
    unsigned limit = *ft->used < ft->capacity ? *ft->used : ft->capacity;
    if (group >= limit)
        return 0;
    unsigned cur = group, frozen = 0;
    for (unsigned d = 0; d < CG_GROUP_MAX; ++d) {
        struct cg_group *g = ft->groups + cur;
        const char *leaf = strrchr(g->path, '/');
        leaf = leaf ? leaf + 1 : g->path;
        if (g->freeze_explicit_thaw || !strcmp(leaf, "Thawed"))
            break;
        if (g->freezer_state != CG_FREE_THAWED || !strcmp(leaf, "Frozen"))
            frozen = 1;
        if (!cur)
            break;
        unsigned p = g->parent;
        if (p >= limit || p == cur)
            break;
        cur = p;
    }
    return (int)frozen;
}

static int cg_v2_group_frozen(const struct cg_tree *vt, unsigned group) {
    unsigned limit = *vt->used < vt->capacity ? *vt->used : vt->capacity;
    unsigned cur = group;
    for (unsigned d = 0; d < CG_GROUP_MAX && cur < limit; ++d) {
        if (vt->groups[cur].self_freeze)
            return 1;
        if (!cur)
            break;
        cur = vt->groups[cur].parent;
    }
    return 0;
}

static void cg_freeze_recalc_locked(unsigned target) {
    if (!tasks || !target || target >= FL_PID_LIMIT)
        return;
    int want = 0;
    struct cg_tree ft = cg_tree_view(CG_TREE_FREEZER);
    if (ft.mounted && atomic_load(ft.mounted)) {
        unsigned g = atomic_load(&ft.member[target]);
        if (g < ft.capacity)
            want = cg_v1_group_frozen(&ft, g);
    }
    if (!want) {
        struct cg_tree vt = cg_tree_view(CG_TREE_V2);
        if (vt.mounted && atomic_load(vt.mounted)) {
            unsigned g = atomic_load(&vt.member[target]);
            if (g < vt.capacity)
                want = cg_v2_group_frozen(&vt, g);
        }
    }
    atomic_store(&tasks->pids.freeze_req[target], (unsigned)want);
}

#ifndef FL_CPU_UNIT
static zx_handle_t cg_local_tokens[FL_PID_LIMIT];
static unsigned cg_local_tok_ids[FL_PID_LIMIT], cg_local_tok_n;
static void cg_local_forget(unsigned id) {
    if (cg_local_tokens[id]) {
        zx_handle_close(cg_local_tokens[id]);
        cg_local_tokens[id] = 0;
    }
    for (unsigned i = 0; i < cg_local_tok_n; ++i)
        if (cg_local_tok_ids[i] == id) {
            cg_local_tok_ids[i] = cg_local_tok_ids[--cg_local_tok_n];
            break;
        }
}
static int cg_freezer_sync_target_local(unsigned id) {
    int want = atomic_load(&tasks->pids.freeze_req[id]) && tasks->owner[id] &&
               !tasks->proc[id].zombie;
    if (!want) {
        cg_local_forget(id);
        return 0;
    }
    if (cg_local_tokens[id])
        return 0;
    if (id == (unsigned)pid)
        return -EAGAIN; // never suspend the caller's own process in its syscall
    uint32_t h = guest_cgroup_process_handle(id);
    if (!h)
        return -EAGAIN;
    zx_handle_t token = 0;
    zx_status_t st = zx_task_suspend(h, &token);
    zx_handle_close(h);
    if (st != ZX_OK) {
        if (token)
            zx_handle_close(token);
        return -EAGAIN;
    }
    cg_local_tokens[id] = token;
    int listed = 0;
    for (unsigned i = 0; i < cg_local_tok_n; ++i)
        if (cg_local_tok_ids[i] == id)
            listed = 1;
    if (!listed && cg_local_tok_n < FL_PID_LIMIT)
        cg_local_tok_ids[cg_local_tok_n++] = id;
    return 0;
}
#else
static unsigned cg_host_frozen[FL_PID_LIMIT];
static int cg_freezer_sync_target_local(unsigned id) {
    unsigned want = atomic_load(&tasks->pids.freeze_req[id]) && tasks->owner[id] ? 1 : 0;
    if (cg_host_frozen[id] == want)
        return 0;
    if (cg_freeze_test_hook) {
        int rc = cg_freeze_test_hook(id, (int)want);
        if (rc)
            return rc;
    }
    cg_host_frozen[id] = want;
    return 0;
}
#endif

static int cg_freezer_sync_all_live(void) {
    int failed = 0;
#ifdef FL_CPU_UNIT
    for (unsigned id = 1; id < FL_PID_LIMIT; ++id)
        if (cg_freezer_sync_target_local(id))
            ++failed;
#else
    for (unsigned i = cg_local_tok_n; i-- > 0;) {
        unsigned id = cg_local_tok_ids[i];
        if (!atomic_load(&tasks->pids.freeze_req[id]) || !tasks->owner[id])
            cg_local_forget(id);
    }
    for (unsigned w = 0; w < (TASK_WORDS + 63) / 64; ++w)
        for (uint64_t gr = tasks->groups[w]; gr; gr &= gr - 1) {
            unsigned word = 64 * w + __builtin_ctzll(gr);
            for (uint64_t bits = tasks->bits[word]; bits; bits &= bits - 1) {
                unsigned id = word * 64 + __builtin_ctzll(bits);
                if (id < FL_PID_LIMIT && tasks->owner[id] &&
                    atomic_load(&tasks->pids.freeze_req[id]) && cg_freezer_sync_target_local(id))
                    ++failed;
            }
        }
#endif
    return failed;
}

static void cg_freezer_close_stale_local(void) {
#ifdef FL_CPU_UNIT
    for (unsigned id = 1; id < FL_PID_LIMIT; ++id)
        if (cg_host_frozen[id] && (!atomic_load(&tasks->pids.freeze_req[id]) || !tasks->owner[id]))
            (void)cg_freezer_sync_target_local(id);
#else
    for (unsigned i = cg_local_tok_n; i-- > 0;) {
        unsigned id = cg_local_tok_ids[i];
        if (!atomic_load(&tasks->pids.freeze_req[id]) || !tasks->owner[id])
            cg_local_forget(id);
    }
#endif
}

void guest_cgroup_freeze_poll(void) {
    if (tasks) {
        cg_freezer_close_stale_local();
        (void)cg_freezer_sync_all_live();
    }
}

#include "cgroup-extra.inc"

// ---- Mount registry in shared memory (lock-free readers, tree-lock writers) ----
static size_t cg_mount_match_len(const struct cg_mount_rec *m, const char *path) {
    if (!m || !path || !atomic_load_explicit(&m->active, memory_order_acquire))
        return 0;
    size_t n = strlen(m->target);
    if (!n || strncmp(path, m->target, n))
        return 0;
    if (n == 1 && m->target[0] == '/')
        return path[0] == '/' ? 1 : 0;
    return !path[n] || path[n] == '/' ? n : 0;
}

static struct cg_mount_rec *cg_find_mount(const char *path) {
    if (!tasks || !path || path[0] != '/')
        return 0;
    struct cg_mount_rec *best = 0;
    size_t best_len = 0;
    for (unsigned i = 0; i < CG_MOUNT_SLOTS; ++i) {
        struct cg_mount_rec *m = &tasks->pids.extra.mounts[i];
        size_t n = cg_mount_match_len(m, path);
        if (n && (!best || n >= best_len)) {
            best = m;
            best_len = n;
        }
    }
    return best;
}

static struct cg_mount_rec *cg_find_mount_exact(const char *target, const char *path) {
    if (!tasks || !target || !target[0])
        return 0;
    for (unsigned i = 0; i < CG_MOUNT_SLOTS; ++i) {
        struct cg_mount_rec *m = &tasks->pids.extra.mounts[i];
        if (!atomic_load_explicit(&m->active, memory_order_acquire) || strcmp(m->target, target))
            continue;
        if (!path || cg_mount_match_len(m, path))
            return m;
        return 0;
    }
    return 0;
}

int cg_path_visible(const char *path) {
    return cg_find_mount(path) != 0;
}

unsigned cg_fs_magic(const char *path) {
    struct cg_mount_rec *m = cg_find_mount(path);
    return m ? (m->v2 ? 0x63677270u : 0x27e0ebu) : 0;
}

static void cg_copy_field(char *dst, size_t cap, const char *src) {
    if (!cap)
        return;
    int n = snprintf(dst, cap, "%s", src ? src : "");
    (void)n;
}

int cg_mount_format(const char *path, char *fstype, size_t fsz, char *opts, size_t osz) {
    struct cg_mount_rec *m = cg_find_mount(path);
    if (!m)
        return 0;
    if (fstype && fsz)
        cg_copy_field(fstype, fsz, m->v2 ? "cgroup2" : "cgroup");
    if (opts && osz)
        cg_copy_field(opts, osz, m->opts);
    return 1;
}

int cg_mount_row_info(unsigned slot, char *target, size_t tsz, char *fstype, size_t fsz,
                      char *opts, size_t osz) {
    if (!tasks || slot >= CG_MOUNT_SLOTS)
        return 0;
    struct cg_mount_rec *m = &tasks->pids.extra.mounts[slot];
    if (!atomic_load_explicit(&m->active, memory_order_acquire))
        return 0;
    if (target && tsz)
        cg_copy_field(target, tsz, m->target);
    if (fstype && fsz)
        cg_copy_field(fstype, fsz, m->v2 ? "cgroup2" : "cgroup");
    if (opts && osz)
        cg_copy_field(opts, osz, m->opts);
    return 1;
}

static void cg_build_mount_opts(struct cg_mount_rec *m, unsigned req_mask) {
    const char *names[CG_CTRL_COUNT] = {
        "pids", "memory", "cpu", "cpuset", "blkio", "freezer", "workingset", "devices", "stune"
    };
    static const unsigned order[CG_CTRL_COUNT] = {0, 1, 3, 2, 4, 5, 6, 7, 8};
    size_t used = 0;
    int n = snprintf(m->opts, sizeof m->opts, "%s", (m->mount_flags & 1u) ? "ro" : "rw");
    if (n > 0)
        used = (size_t)n < sizeof m->opts ? (size_t)n : sizeof m->opts - 1;
    for (unsigned i = 0; i < CG_CTRL_COUNT; ++i) {
        unsigned bit = 1u << order[i];
        if (!(req_mask & bit))
            continue;
        int w = snprintf(m->opts + used, sizeof m->opts - used, ",%s", names[order[i]]);
        if (w > 0 && used + (size_t)w < sizeof m->opts)
            used += (size_t)w;
    }
    if (m->noprefix && used + 17 < sizeof m->opts) {
        memcpy(m->opts + used, ",cpuset_noprefix", 16);
        used += 16;
        m->opts[used] = 0;
    }
}

static unsigned cg_ctrl_bit_for_name(const char *name, size_t len) {
    static const char *const names[CG_CTRL_COUNT] = {
        "pids", "memory", "cpu", "cpuset", "blkio", "freezer", "workingset", "devices", "stune"
    };
    for (unsigned i = 0; i < CG_CTRL_COUNT; ++i)
        if (strlen(names[i]) == len && !strncmp(names[i], name, len))
            return 1u << i;
    if (len == 9 && !strncmp(name, "schedtune", 9))
        return 1u << CG_CTRL_STUNE;
    return 0;
}

static int cg_create_group_locked(struct cg_tree *c, unsigned parent, const char *rel,
                                  unsigned mode, unsigned v2) {
    if (strlen(rel) >= sizeof c->groups[0].path)
        return -ENAMETOOLONG;
    unsigned free_slot = c->capacity;
    unsigned lim = *c->used < c->capacity ? *c->used : c->capacity;
    for (unsigned i = 1; i < lim; ++i)
        if (!c->groups[i].serial) {
            free_slot = i;
            break;
        }
    if (free_slot == c->capacity) {
        if (*c->used >= c->capacity)
            return -ENOSPC;
        free_slot = (*c->used)++;
    }
    cg_group_defaults(c, free_slot, parent, rel, mode, v2);
    unsigned next_serial = ++(*c->serial);
    if (!next_serial)
        next_serial = ++(*c->serial);
    c->groups[free_slot].serial = next_serial;
    return (int)free_slot;
}

static int cg_init_root_locked(struct cg_tree *c, unsigned mode, unsigned v2) {
    if (*c->mounted)
        return 0;
    cg_group_defaults(c, 0, 0, "/", mode ? mode : 0755, v2);
    *c->serial = 1;
    c->groups[0].serial = 1;
    *c->used = 1;
    atomic_store(c->mounted, 1);
    return 0;
}

static int cg_find_group_rel(struct cg_tree *c, const char *rel) {
    if (!strcmp(rel, "/"))
        return c->groups[0].serial ? 0 : -1;
    unsigned lim = *c->used < c->capacity ? *c->used : c->capacity;
    for (unsigned i = 1; i < lim; ++i)
        if (c->groups[i].serial && !strcmp(c->groups[i].path, rel))
            return (int)i;
    return -1;
}

static struct cg_mount_rec *cg_register_mount_rec_locked(unsigned tree, const char *target,
                                                         unsigned kind_mask, unsigned noprefix,
                                                         unsigned flags, unsigned v2,
                                                         unsigned hier_id, const char *label) {
    size_t tlen = strlen(target);
    while (tlen > 1 && target[tlen - 1] == '/')
        --tlen;
    if (!tlen || tlen >= 256)
        return 0;
    struct cg_mount_rec *rec = 0, *free_rec = 0;
    for (unsigned i = 0; i < CG_MOUNT_SLOTS; ++i) {
        struct cg_mount_rec *m = &tasks->pids.extra.mounts[i];
        if (!atomic_load_explicit(&m->active, memory_order_acquire)) {
            if (!free_rec)
                free_rec = m;
            continue;
        }
        if (strlen(m->target) == tlen && !strncmp(m->target, target, tlen)) {
            rec = m;
            break;
        }
    }
    if (!rec) {
        if (!free_rec)
            return 0;
        rec = free_rec;
        memset(rec, 0, sizeof *rec);
        memcpy(rec->target, target, tlen);
        rec->target[tlen] = 0;
    }
    rec->tree = tree;
    rec->v2 = v2;
    rec->noprefix = noprefix;
    rec->mount_flags = flags;
    rec->hier_id = hier_id;
    cg_copy_field(rec->label, sizeof rec->label, label ? label : "");
    rec->kind_mask = kind_mask;
    cg_build_mount_opts(rec, kind_mask);
    atomic_store_explicit(&rec->active, 1, memory_order_release);
    return rec;
}

static int cg_mount_hierarchy(const char *path, struct cg_req *r) {
    char raw[512];
    if (r->text) {
        size_t n = strlen(r->text);
        if (n >= sizeof raw)
            return -EINVAL;
        memcpy(raw, r->text, n + 1);
    } else
        raw[0] = 0;

    unsigned req_mask = 0, noprefix = 0, named_present = 0;
    char named_name[56], label[64];
    label[0] = 0;
    named_name[0] = 0;
    for (size_t pos = 0; raw[pos];) {
        while (raw[pos] == ',' || raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\n')
            ++pos;
        if (!raw[pos])
            break;
        size_t end = pos;
        while (raw[end] && raw[end] != ',' && raw[end] != ' ' && raw[end] != '\t' && raw[end] != '\n')
            ++end;
        char tokbuf[128];
        size_t len = end - pos;
        if (len >= sizeof tokbuf)
            return -EINVAL;
        memcpy(tokbuf, raw + pos, len);
        tokbuf[len] = 0;
        char *tok = cg_trim(tokbuf);
        size_t tl = strlen(tok);
        if (tl && strcmp(tok, "none") && strcmp(tok, "remount")) {
            unsigned bit = cg_ctrl_bit_for_name(tok, tl);
            if (bit)
                req_mask |= bit;
            else if (!strcmp(tok, "cpuset_noprefix"))
                noprefix = 1;
            else if (tl > 5 && !strncmp(tok, "name=", 5)) {
                size_t nl = tl - 5;
                if (nl >= sizeof named_name)
                    return -EINVAL;
                memcpy(named_name, tok + 5, nl);
                named_name[nl] = 0;
                named_present = 1;
            }
        }
        pos = raw[end] ? end + 1 : end;
    }

    unsigned root_mode = (r->mode & 0777u) ? (r->mode & 0777u) : 0755u;
    unsigned flags = r->flags;
    if (r->fstype_v2) {
        struct cg_tree v = cg_tree_view(CG_TREE_V2);
        int rc = cg_init_root_locked(&v, root_mode, 1);
        if (rc)
            return rc;
        tasks->pids.extra.trees[CG_TREE_V2 - 4].hier_id = 0;
        struct cg_mount_rec *m = cg_register_mount_rec_locked(
            CG_TREE_V2, path, FB_V2_CONTROLLERS | FB_BLKIO | FB_FREEZER, noprefix, flags, 1, 0, "");
        return m ? 0 : -ENOSPC;
    }

    if (named_present) {
        snprintf(label, sizeof label, "name=%s", named_name);
        unsigned slot = CG_EXTRA_TREES;
        for (unsigned e = 6; e < CG_EXTRA_TREES; ++e)
            if (tasks->pids.extra.trees[e].used &&
                !strcmp(tasks->pids.extra.trees[e].label, label)) {
                slot = e;
                break;
            }
        if (slot == CG_EXTRA_TREES) {
            for (unsigned e = 6; e < CG_EXTRA_TREES; ++e)
                if (!tasks->pids.extra.trees[e].mounted) {
                    slot = e;
                    break;
                }
            if (slot == CG_EXTRA_TREES)
                return -ENOSPC;
            if (tasks->pids.extra.next_hier_id < 4)
                tasks->pids.extra.next_hier_id = 4;
            tasks->pids.extra.trees[slot].hier_id = ++tasks->pids.extra.next_hier_id;
            cg_copy_field(tasks->pids.extra.trees[slot].label, 64, label);
            tasks->pids.extra.trees[slot].kind = CG_CTRL_COUNT;
        }
        unsigned tree = 4 + slot;
        struct cg_tree c = cg_tree_view(tree);
        int rc = cg_init_root_locked(&c, root_mode, 0);
        if (rc)
            return rc;
        struct cg_mount_rec *m = cg_register_mount_rec_locked(
            tree, path, req_mask, noprefix, flags, 0,
            tasks->pids.extra.trees[slot].hier_id, label);
        return m ? 0 : -ENOSPC;
    }

    if (!req_mask) {
        unsigned lt = cg_type(path);
        if (lt < 4)
            req_mask = 1u << (lt == 0 ? CG_CTRL_PIDS : lt == 1 ? CG_CTRL_MEMORY :
                              lt == 2 ? CG_CTRL_CPUSET : CG_CTRL_CPU);
        else
            return -EINVAL;
    }

    unsigned tree = CG_TREE_COUNT, first_tree = CG_TREE_COUNT, bound_tree = CG_TREE_COUNT;
    unsigned conflicts = 0;
    for (unsigned ctrl = 0; ctrl < CG_CTRL_COUNT; ++ctrl) {
        if (!(req_mask & (1u << ctrl)))
            continue;
        unsigned t = cg_tree_for_ctrl(ctrl);
        if (first_tree == CG_TREE_COUNT)
            first_tree = t;
        struct cg_tree v = cg_tree_view(t);
        if (atomic_load(v.mounted)) {
            if (bound_tree != CG_TREE_COUNT && bound_tree != t)
                conflicts = 1;
            bound_tree = t;
        }
    }
    if (conflicts)
        return -EBUSY;
    tree = bound_tree != CG_TREE_COUNT ? bound_tree : first_tree;

    struct cg_tree c = cg_tree_view(tree);
    int rc = cg_init_root_locked(&c, root_mode, 0);
    if (rc)
        return rc;

    unsigned primary_ctrl = CG_CTRL_PIDS;
    for (unsigned ctrl = 0; ctrl < CG_CTRL_COUNT; ++ctrl)
        if (req_mask & (1u << ctrl)) {
            primary_ctrl = ctrl;
            break;
        }
    unsigned hier_id = tree < 4 ? tree + 1 :
                       tasks->pids.extra.trees[tree - 4].hier_id;
    if (tree >= 4 && !hier_id) {
        if (tasks->pids.extra.next_hier_id < 4)
            tasks->pids.extra.next_hier_id = 4;
        hier_id = ++tasks->pids.extra.next_hier_id;
        tasks->pids.extra.trees[tree - 4].hier_id = hier_id;
    }
    static const char *const legacy_labels[4] = {"pids", "memory", "cpuset", "cpu"};
    const char *lbl = tree < 4 ? legacy_labels[tree] : tasks->pids.extra.trees[tree - 4].label;
    if (!lbl || !*lbl) {
        static const char *const ctrl_labels[CG_CTRL_COUNT] = {
            "pids", "memory", "cpu", "cpuset", "blkio", "freezer", "workingset", "devices", "stune"
        };
        lbl = ctrl_labels[primary_ctrl];
        if (tree >= 4)
            cg_copy_field(tasks->pids.extra.trees[tree - 4].label, 64, lbl);
        tasks->pids.extra.trees[tree - 4].kind = (unsigned)primary_ctrl;
    }

    struct cg_mount_rec *m = cg_register_mount_rec_locked(
        tree, path, req_mask, noprefix, flags, 0, hier_id, lbl);
    if (!m)
        return -ENOSPC;

    if (tree == CG_TREE_WORKSET) {
        const char *const mons[] = {"/monitor0", "/monitor1"};
        for (unsigned i = 0; i < 2; ++i)
            if (cg_find_group_rel(&c, mons[i]) < 0)
                (void)cg_create_group_locked(&c, 0, mons[i], 0755, 0);
    } else if (tree == CG_TREE_FREEZER) {
        const char *const subs[] = {"/Frozen", "/Thawed"};
        for (unsigned i = 0; i < 2; ++i)
            if (cg_find_group_rel(&c, subs[i]) < 0)
                (void)cg_create_group_locked(&c, 0, subs[i], 0755, 0);
    }
    return 0;
}

static int cg_self_text(struct cg_req *r) {
    if (!r->text || !r->size)
        return -EINVAL;
    size_t used = 0;
    struct cg_tree vt = cg_tree_view(CG_TREE_V2);
    if (atomic_load(vt.mounted)) {
        unsigned mg = pid >= 0 && pid < FL_PID_LIMIT ? atomic_load(&vt.member[pid]) : 0;
        if (mg >= *vt.used || (mg && !vt.groups[mg].serial))
            mg = 0;
        if (cg_fmt(r->text, r->size, &used, "0::%s\n", vt.groups[mg].path))
            return -EOVERFLOW;
    }
    unsigned max_hid = tasks->pids.extra.next_hier_id;
    if (max_hid < 4)
        max_hid = 4;
    if (max_hid > 256)
        max_hid = 256;
    for (unsigned hid = 1; hid <= max_hid; ++hid) {
        for (unsigned t = 0; t < CG_TREE_COUNT; ++t) {
            if (t == CG_TREE_V2)
                continue;
            struct cg_tree c = cg_tree_view(t);
            if (!atomic_load(c.mounted))
                continue;
            unsigned tree_hid = t < 4 ? t + 1 : tasks->pids.extra.trees[t - 4].hier_id;
            if (tree_hid != hid)
                continue;
            const char *label = t < 4 ?
                (t == 0 ? "pids" : t == 1 ? "memory" : t == 2 ? "cpuset" : "cpu") :
                tasks->pids.extra.trees[t - 4].label;
            unsigned mg = pid >= 0 && pid < FL_PID_LIMIT ? atomic_load(&c.member[pid]) : 0;
            unsigned lim = *c.used < c.capacity ? *c.used : c.capacity;
            if (mg >= lim || (mg && !c.groups[mg].serial))
                mg = 0;
            if (cg_fmt(r->text, r->size, &used, "%u:%s:%s\n", hid, label, c.groups[mg].path))
                return -EOVERFLOW;
            break;
        }
    }
    if (!used) {
        if (r->size < sizeof "0::/\n")
            return -EOVERFLOW;
        memcpy(r->text, "0::/\n", sizeof "0::/\n");
        return 6;
    }
    return (int)used;
}

static unsigned cg_group_inode(struct cg_tree *c, unsigned group, unsigned slot) {
    unsigned long long s = c->groups[group].serial;
    return (unsigned)((s * (1u << (CG_INODE_SHIFT + 4))) + (c->tree_id << CG_INODE_SHIFT) + slot);
}

static int cg_do(const char *path, struct cg_req *r, int *freeze_dirty) {
    if (r->action == CG_SELF)
        return cg_self_text(r);
    if (r->action == CG_MOUNT)
        return cg_mount_hierarchy(path, r);
    if (!path || path[0] != '/')
        return -EINVAL;

    struct cg_mount_rec *m = r->mount_target ? cg_find_mount_exact(r->mount_target, path) :
        cg_find_mount(path);
    if (!m)
        return -ENOENT;
    struct cg_tree c = cg_tree_view(m->tree);
    if (!atomic_load(c.mounted))
        return -ENOENT;

    const char *rel = path + strlen(m->target);
    if (!*rel)
        rel = "/";
    char relbuf[512];
    size_t rl = strlen(rel);
    if (rl >= sizeof relbuf)
        return -ENAMETOOLONG;
    memcpy(relbuf, rel, rl + 1);
    while (rl > 1 && relbuf[rl - 1] == '/')
        relbuf[--rl] = 0;

    unsigned id = 0, fid = (unsigned)-1, slot = 0;
    struct cg_group *g = 0;
    int gid = cg_find_group_rel(&c, relbuf);
    int known_file = 0;
    if (gid >= 0) {
        id = (unsigned)gid;
    } else {
        char *slash = strrchr(relbuf, '/');
        if (!slash || !slash[1])
            return -EINVAL;
        const char *leaf = slash + 1;
        char prel[512];
        size_t pl = (size_t)(slash - relbuf);
        if (!pl) {
            prel[0] = '/'; prel[1] = 0;
        } else {
            if (pl >= sizeof prel)
                return -ENAMETOOLONG;
            memcpy(prel, relbuf, pl);
            prel[pl] = 0;
        }
        int pgid = cg_find_group_rel(&c, prel);
        if (pgid < 0) {
            if (r->action != CG_MKDIR)
                return -ENOENT;
        } else {
            int f = cg_find_file(&c, m, (unsigned)pgid, leaf);
            if (f >= 0) {
                id = (unsigned)pgid;
                fid = (unsigned)f;
                slot = fid + 1;
                known_file = 1;
            } else if (r->action != CG_MKDIR) {
                return -ENOENT;
            }
        }

        if (!known_file && r->action == CG_MKDIR) {
            // Create any missing intermediate groups below the nearest ancestor group.
            char prefix[512];
            strcpy(prefix, relbuf);
            // Validate components, depth and names.
            unsigned depth = 0;
            for (const char *s = prefix; *s;) {
                while (*s == '/') ++s;
                if (!*s) break;
                const char *end = s;
                while (*end && *end != '/') ++end;
                size_t nl = (size_t)(end - s);
                if (!nl || nl > CG_NAME_MAX)
                    return -ENAMETOOLONG;
                if ((nl == 1 && s[0] == '.') || (nl == 2 && s[0] == '.' && s[1] == '.'))
                    return -EINVAL;
                ++depth;
                s = end;
            }
            if (!depth || depth > CG_DEPTH_MAX)
                return -EACCES;

            char cur[512] = "";
            int cur_id = 0;
            for (const char *s = prefix; *s;) {
                while (*s == '/') ++s;
                if (!*s) break;
                const char *end = s;
                while (*end && *end != '/') ++end;
                size_t nl = (size_t)(end - s);
                size_t cl = strlen(cur);
                cur[cl++] = '/';
                memcpy(cur + cl, s, nl);
                cur[cl + nl] = 0;
                int existing = cg_find_group_rel(&c, cur);
                int is_last = (*end == 0);
                if (existing >= 0) {
                    cur_id = existing;
                    if (is_last)
                        return -EEXIST;
                } else {
                    int f = cg_find_file(&c, m, (unsigned)cur_id, cur + cl);
                    if (f >= 0)
                        return -EEXIST;
                    if (cg_access(&c.groups[cur_id].node[0], 3))
                        return -EACCES;
                    unsigned mmode = is_last ? (r->mode & 0777u) : 0755u;
                    int nc = cg_create_group_locked(&c, (unsigned)cur_id, cur,
                                                    mmode ? mmode : 0755, m->v2);
                    if (nc < 0)
                        return nc;
                    cur_id = nc;
                }
                s = end;
            }
            r->group = (unsigned)cur_id;
            r->serial = c.groups[cur_id].serial;
            r->inode = cg_group_inode(&c, (unsigned)cur_id, 0);
            r->tree = c.tree_id;
            r->mode = c.groups[cur_id].node[0].mode;
            r->uid = c.groups[cur_id].node[0].uid;
            r->gid = c.groups[cur_id].node[0].gid;
            return 0;
        }
    }

    g = &c.groups[id];
    if (fid == (unsigned)-1)
        slot = 0;
    struct cg_node *n = &g->node[slot];
    unsigned inode = cg_group_inode(&c, id, slot);
    if (r->inode && r->inode != inode)
        return -ENODEV;
    r->inode = inode;
    r->group = id;
    r->serial = g->serial;
    r->tree = c.tree_id;

    // Ancestor search permission on directory chain above this node.
    for (unsigned p = id ? g->parent : 0, d = 0; d < CG_GROUP_MAX; ++d) {
        if (p >= c.capacity || p >= *c.used)
            break;
        if (cg_access(&c.groups[p].node[0], 1))
            return -EACCES;
        if (!p)
            break;
        p = c.groups[p].parent;
    }

    switch (r->action) {
    case CG_LOOKUP:
        r->mode = n->mode;
        r->uid = n->uid;
        r->gid = n->gid;
        return cg_access(n, r->access);
    case CG_MKDIR:
        return -EEXIST;
    case CG_REMOVE:
        if (fid != (unsigned)-1)
            return -ENOTDIR;
        if (!id)
            return -EBUSY;
        if (cg_access(&c.groups[g->parent].node[0], 3))
            return -EACCES;
        for (unsigned i = 1; i < *c.used && i < c.capacity; ++i)
            if (c.groups[i].serial && c.groups[i].parent == id)
                return -EBUSY;
        if (cg_count(&c, id, 0, 0, 0, 0))
            return -EBUSY;
        g->serial = 0;
        return 0;
    case CG_MODE:
        if (cred.uid != n->uid && !(cred.effective & (1UL << 3)))
            return -EPERM;
        n->mode = (n->mode & 0170000u) | (r->mode & 07777u);
        return 0;
    case CG_OWNER:
        if (!(cred.effective & 1))
            return -EPERM;
        if (r->uid != UINT32_MAX)
            n->uid = r->uid;
        if (r->gid != UINT32_MAX)
            n->gid = r->gid;
        return 0;
    case CG_DIRECTORY: {
        if (fid != (unsigned)-1)
            return -ENOTDIR;
        if (!r->text || r->cookie > 100000u)
            return -EINVAL;
        const char *name = 0;
        unsigned type = 0;
        if (!cg_dir_entry(&c, m, id, (unsigned)r->cookie, &name, &type))
            return 0;
        strcpy(r->text, name);
        r->mode = type;
        return 1;
    }
    case CG_READ:
        if (fid == (unsigned)-1)
            return -EISDIR;
        if (!r->text || !r->size)
            return -EINVAL;
        {
            int ac = cg_access(n, 4);
            if (ac)
                return ac;
        }
        return cg_file_read(&c, m, id, (int)fid, r->text, r->size);
    case CG_WRITE:
        if (fid == (unsigned)-1)
            return -EISDIR;
        if (!r->text)
            return -EINVAL;
        {
            int ac = cg_access(n, 2);
            if (ac)
                return ac;
        }
        return cg_file_write(&c, m, id, (int)fid, r->text, freeze_dirty);
    default:
        return -EINVAL;
    }
}

int cg_remove_mount_rec(const char *target) {
    if (!tasks || !target || !target[0])
        return -EINVAL;
    int rc = cg_enter();
    if (rc)
        return rc;
    for (unsigned i = 0; i < CG_MOUNT_SLOTS; ++i) {
        struct cg_mount_rec *m = &tasks->pids.extra.mounts[i];
        if (atomic_load_explicit(&m->active, memory_order_acquire) &&
            !strcmp(m->target, target)) {
            atomic_store_explicit(&m->active, 0, memory_order_release);
            break;
        }
    }
    cg_leave();
    return 0;
}

int guest_cgroup(const char *path, struct cg_req *r) {
    if (!tasks || !r)
        return -ENODEV;
    cg_freezer_close_stale_local();
    int freeze_dirty = 0;
    int rc = cg_enter();
    if (rc)
        return rc;
    rc = cg_do(path, r, &freeze_dirty);
    cg_leave();
    if (freeze_dirty) {
        int failed = cg_freezer_sync_all_live();
        int lrc = cg_enter();
        if (!lrc) {
            if (r->group < CG_GROUP_MAX || r->group < CG_EXTRA_GROUP_MAX) {
                struct cg_tree c = cg_tree_view(r->tree);
                if (r->group < c.capacity && c.groups[r->group].serial == r->serial &&
                    c.groups[r->group].freezer_state == CG_FREE_FREEZING)
                    c.groups[r->group].freezer_state = failed ? CG_FREE_FREEZING : CG_FREE_FROZEN;
            }
            cg_leave();
        }
        if (!rc && failed)
            rc = -EAGAIN;
    }
    return rc;
}

int guest_controller_mounted(unsigned type) {
    return tasks && type < 4 && atomic_load(cg_tree_view(type).mounted);
}
