#include "sandbox-bind-preexec.h"
// Volatile guest bind mounts. A shared root and its peers map to one backing
// directory. Child mounts are keyed by peer group and backing path, so a
// mount event is visible at all peers but not at an unrelated private alias.
struct guest_bind {
    char source[512], target[512];
    unsigned group, parent, unbindable;
    uint64_t mount_id; // lazy per-namespace identity for open_tree handles
    unsigned mount_kind, mount_flags; // enum guest_mount_kind and mount(2) flags
};
// New guest threads share the parent's mount table and cwd until unshare.
// The initial view lives for the life of the Zircon process. Fork snapshots
// serialize the calling thread's view into the new process.
struct guest_mount_ns {
    atomic_uint refs;
    uint64_t inode;
    unsigned mount_count;
    struct guest_bind mounts[256];
    // One-based indices, local to this namespace. Appends are indexed lazily
    // under the same guest gate that protects the authoritative table.
    unsigned indexed;
    unsigned short heads[512], previous[256];
    char root[512], old_root[512], put_old[512];
    char cwd[512];
};
static struct guest_mount_ns base_view = {.cwd = "/"};
static _Thread_local struct guest_mount_ns *fs_view = &base_view;

struct guest_mount_ns *mount_ns_retain(void) {
    if (fs_view != &base_view)
        atomic_fetch_add_explicit(&fs_view->refs, 1, memory_order_relaxed);
    return fs_view;
}
void mount_ns_release(struct guest_mount_ns *view) {
    if (view != &base_view && atomic_fetch_sub_explicit(&view->refs, 1, memory_order_acq_rel) == 1)
        free(view);
}
void mount_ns_adopt(struct guest_mount_ns *view) {
    struct guest_mount_ns *old = fs_view;
    fs_view = view ? view : &base_view;
    mount_ns_release(old);
}
static int cg_visible(const char *path);
static int workspace_created(struct file *f);
static struct file *import_wsfile(const char *path);
int cg_remove_mount_rec(const char *target);
static int unshare_mount_ns(unsigned long flags) {
    if (!flags)
        return 0;
    // CLONE_NEWNS implies CLONE_FS. Never claim network or user isolation.
    if (flags != 0x20000 && flags != (0x20000 | 0x200))
        return -22;
    if (!guest_mount_capable())
        return -1;
    struct guest_mount_ns *copy = calloc(1, sizeof *copy);
    if (!copy)
        return -12;
    atomic_init(&copy->refs, 1);
    copy->mount_count = fs_view->mount_count;
    memcpy(copy->mounts, fs_view->mounts, copy->mount_count * sizeof *copy->mounts);
    strcpy(copy->cwd, fs_view->cwd);
    strcpy(copy->root, fs_view->root);
    strcpy(copy->old_root, fs_view->old_root);
    strcpy(copy->put_old, fs_view->put_old);
    mount_ns_adopt(copy);
    return 0;
}

// A private root has no master. A singleton shared leaf becomes private.
// Reject peer topologies requiring an upstream propagation channel before
// mutating any part of the table.
static int slave_root(void) {
    if (!guest_mount_capable())
        return -1;
    uint64_t seen = 0;
    for (unsigned i = 0; i < fs_view->mount_count; ++i) {
        struct guest_bind *m = &fs_view->mounts[i];
        if (m->parent || (m->group && (seen & (1ULL << (m->group - 1)))))
            return -95;
        if (m->group)
            seen |= 1ULL << (m->group - 1);
    }
    for (unsigned i = 0; i < fs_view->mount_count; ++i)
        fs_view->mounts[i].group = fs_view->mounts[i].unbindable = 0;
    return 0;
}

static int below(const char *path, const char *root) {
    size_t n = strlen(root);
    return !strncmp(path, root, n) && (!path[n] || path[n] == '/');
}

static int detached_mount_busy(const char *path);
static int mount_busy(const char *path) {
    if ((guest_log_volume(path) && !strcmp(path, "/log")) || detached_mount_busy(path))
        return 1;
    for (unsigned i = 0; i < fs_view->mount_count; ++i)
        if (below(fs_view->mounts[i].target, path) || below(fs_view->mounts[i].source, path))
            return 1;
    return 0;
}

static void reset_mount_index(void) {
    fs_view->indexed = 0;
    memset(fs_view->heads, 0, sizeof fs_view->heads);
}

static struct guest_bind *covering_mount(const char *path, unsigned parent) {
    // Hash each component boundary in one pass. The newest covering mount
    // wins even if an older mount has a longer target. Check actual targets
    // and parent groups for collisions and propagation changes.
    if (!fs_view->mount_count)
        return NULL;
    while (fs_view->indexed < fs_view->mount_count) {
        unsigned i = fs_view->indexed++;
        unsigned h = 2166136261u;
        const unsigned char *p = (const unsigned char *)fs_view->mounts[i].target;
        while (*p)
            h = (h ^ *p++) * 16777619u;
        unsigned bucket = h & 511u;
        fs_view->previous[i] = fs_view->heads[bucket];
        fs_view->heads[bucket] = i + 1;
    }
    unsigned h = 2166136261u, best = 0;
    for (size_t n = 0; ; ++n) {
        if (!path[n] || path[n] == '/') {
            for (unsigned slot = fs_view->heads[h & 511u]; slot > best;
                 slot = fs_view->previous[slot - 1]) {
                struct guest_bind *m = &fs_view->mounts[slot - 1];
                if (m->parent == parent && below(path, m->target)) {
                    best = slot;
                    break;
                }
            }
        }
        if (!path[n])
            break;
        h = (h ^ (unsigned char)path[n]) * 16777619u;
    }
    return best ? &fs_view->mounts[best - 1] : NULL;
}

static int map_mount(char *path, const struct guest_bind *m) {
    size_t orig = strlen(m->target), replacement = strlen(m->source);
    size_t rest = strlen(path + orig) + 1;
    if (replacement + rest > 512)
        return -36;
    memmove(path + replacement, path + orig, rest);
    memcpy(path, m->source, replacement);
    return 0;
}

#include "proc-table.h"
extern struct task_table *tasks;
#ifdef FL_BOARD_HMDFS
extern int fl_board_hm_resolve(char *, unsigned);
#endif
static int hm_resolve(char *path) {
    if (!tasks || (strncmp(path, "/mnt/user/", 10) && strncmp(path, "/mnt/hmdfs/", 11) && strncmp(path, "/mnt/share/", 11) &&
                   strncmp(path, "/storage/media/", 15) && strncmp(path, "/storage/cloud/", 15)))
        return 0;
#ifdef FL_BOARD_HMDFS
    return fl_board_hm_resolve(path, guest_real_uid());
#else
    return hm_translate(&tasks->hm, path, guest_real_uid());
#endif
}
static int hm_no_delete(const char *path) {
    return tasks && hm_protected(&tasks->hm, path);
}
static int resolve_mount(char *path) {
    struct guest_bind *m = covering_mount(path, 0);
    int rc = m ? map_mount(path, m) : 0;
    if (!rc && m && m->group) {
        m = covering_mount(path, m->group);
        if (m)
            rc = map_mount(path, m);
    }
    return rc ? rc : hm_resolve(path);
}

static int group_children(unsigned group) {
    for (unsigned i = 0; group && i < fs_view->mount_count; ++i)
        if (fs_view->mounts[i].parent == group)
            return 1;
    return 0;
}

static uint64_t mount_groups_used(void) {
    uint64_t used = 0;
    for (unsigned i = 0; i < fs_view->mount_count; ++i)
        if (fs_view->mounts[i].group)
            used |= 1ULL << (fs_view->mounts[i].group - 1);
    return used;
}

static int image_mount_path(const char *path) {
    return below(path, "/system") || below(path, "/vendor") || below(path, "/sys_prod") ||
           below(path, "/chip_prod") || below(path, "/module_update") ||
           below(path, "/cust") || below(path, "/preload") || below(path, "/version") ||
           below(path, "/patch_hw") || (!guest_log_volume(path) && below(path, "/log"));
}

static int virtual_mount_path(const char *path) {
    return below(path, "/dev") || below(path, "/proc") || below(path, "/sys") ||
           below(path, "/config") || !strcmp(path, "/data") || !strcmp(path, "/mnt") ||
           !strcmp(path, "/storage");
}

static const struct file *hap_mount_directory(const char *path);

// Require the actual directory in the active guest index, including when
// restoring a snapshot. Synthetic devices and redirects are not bind roots.
static const struct file *mount_source(const char *path, int allow_import) {
    if (storage_child(path) || guest_log_volume(path)) {
        const struct file *f = workspace(path, 0);
        if (!f && allow_import)
            f = import_dir(path);
        // ROM-backed module directories also survive namespace restore.
        if (!f && !strncmp(path, "/data/app/el1/bundle/public/com.huawei.hmos.arkwebcore",
                           sizeof "/data/app/el1/bundle/public/com.huawei.hmos.arkwebcore" - 1) &&
            !installer_label_subject())
            f = hap_mount_directory(path);
        return f && (f->mode >> 12) == 4 ? f : NULL;
    }
    if (!image_mount_path(path) && !virtual_mount_path(path))
        return NULL;
    const struct file *f = lookup(path);
    // A synthetic superblock can be a bind source only after mount.
    static const struct file pseudo[] = {
        {"/proc", NULL, 0, 0040555}, {"/sys", NULL, 0, 0040555},
        {"/config", NULL, 0, 0040755}
    };
    if (!f) {
        const struct guest_bind *at = covering_mount(path, 0);
        if (at && !strcmp(at->target, path) && !strcmp(at->source, path))
            for (unsigned i = 0; i < sizeof pseudo / sizeof *pseudo; ++i)
                if (!strcmp(path, pseudo[i].path))
                    return &pseudo[i];
    }
    static const struct file placeholders[] = {
        {"/mnt", NULL, 0, 0040755},
        {"/storage", NULL, 0, 0040755},
        {"/sys/kernel", NULL, 0, 0040555},
        {"/sys/kernel/debug", NULL, 0, 0040500},
        {"/sys/kernel/debug/tracing", NULL, 0, 0040500},
        {"/sys/kernel/tracing", NULL, 0, 0040755},
        {"/sys/fs", NULL, 0, 0040555},
        {"/sys/fs/cgroup", NULL, 0, 0040755},
        {"/sec_storage", NULL, 0, 0040700},
        {"/sys/fs/bpf", NULL, 0, 0040755},
        {"/sys/fs/pstore", NULL, 0, 0040755},
    };
    if (!f)
        for (size_t i = 0; i < sizeof placeholders / sizeof placeholders[0]; ++i)
            if (!strcmp(path, placeholders[i].path))
                return &placeholders[i];
    return f && !strcmp(f->path, path) && (f->mode >> 12) == 4 ? f : NULL;
}

// Keys for private children remain in guest coordinates. Only mounts shared
// across peers are keyed by group and the backing path inside that group.
static int mount_key(char *path, unsigned *parent, struct guest_bind **at) {
    struct guest_bind *m = covering_mount(path, 0);
    *parent = 0;
    if (m && m->group && strcmp(path, m->target)) {
        int rc = map_mount(path, m);
        if (rc)
            return rc;
        *parent = m->group;
        m = covering_mount(path, *parent);
    }
    *at = m;
    return 0;
}

static int mount_backing(char *path, unsigned parent) {
    struct guest_bind *m = covering_mount(path, parent);
    int rc = m ? map_mount(path, m) : 0;
    return rc ? rc : hm_resolve(path);
}

static int mount_restore_target(const char *target, unsigned parent) {
    char backing[512];
    strcpy(backing, target);
    if (parent) {
        unsigned i;
        for (i = 0; i < fs_view->mount_count; ++i) {
            const struct guest_bind *peer = &fs_view->mounts[i];
            if (peer->group == parent && below(target, peer->source) && strcmp(target, peer->source))
                break;
        }
        if (i == fs_view->mount_count)
            return 0;
    }
    return !mount_backing(backing, parent) && mount_source(backing, 0);
}

// Newer layers hide all older descendants until detached. A child added
// after the selected layer belongs to it, including any stacked children.
static int mount_descendant(const struct guest_bind *at, const struct guest_bind *m) {
    return m > at && m->parent == at->parent && below(m->target, at->target);
}

static long detach_mount(struct guest_bind *at, unsigned long flags) {
    if (!at || (flags & ~15UL) || ((flags & 4) && (flags & 3)))
        return -22;
    if (flags & 4) // No usage/expiry mark tracking on the VMO-backed filesystem.
        return -95;
    if (group_children(at->group))
        return -16;
    if (!(flags & 2))
        FOR_OPEN_FD(int, fd, 0)
            if (handles[fd].file && below(handles[fd].file->path, at->source))
                return -16;
    struct guest_bind *end = fs_view->mounts + fs_view->mount_count;
    for (struct guest_bind *m = at + 1; m < end; ++m)
        if (mount_descendant(at, m) && (!(flags & 2) || group_children(m->group)))
            return -16;
    // Keep the key stable until the pass has finished, and compact only the
    // affected subtree. Older covered layers become visible again.
    struct guest_bind *next = at + 1;
    for (struct guest_bind *m = at + 1; m < end; ++m)
        if (!mount_descendant(at, m))
            *next++ = *m;
    memmove(at, at + 1, (size_t)(next - (at + 1)) * sizeof *at);
    fs_view->mount_count -= (unsigned)(end - next) + 1;
    reset_mount_index();
    return 0;
}

static long propagation_change(struct guest_bind *at, unsigned long type, int recurse) {
    if (!at)
        return -22;
    // Preflight the entire tree so a failed recursive operation leaves the
    // earlier members unchanged. A slave with live peers needs a master link.
    struct guest_bind *end = fs_view->mounts + fs_view->mount_count;
    uint64_t free_groups = ~mount_groups_used();
    unsigned needed = 0;
    for (struct guest_bind *m = at; m < end; ++m) {
        if (m != at && (!recurse || !mount_descendant(at, m)))
            continue;
        if (type == (1UL << 20)) {
            if (recurse && group_children(m->group) && !m->group)
                return -95;
            if (!m->group)
                ++needed;
        } else if (m->group) {
            if (group_children(m->group))
                return -95;
            if (type == (1UL << 19))
                for (struct guest_bind *p = fs_view->mounts; p < end; ++p)
                    if (p != m && p->group == m->group)
                        return -95;
        }
    }
    if (needed > (unsigned)__builtin_popcountll(free_groups))
        return -28;
    for (struct guest_bind *m = at; m < end; ++m) {
        if (m != at && (!recurse || !mount_descendant(at, m)))
            continue;
        m->unbindable = type == (1UL << 17);
        if (type != (1UL << 20))
            m->group = 0;
        else {
            m->parent = 0;
            if (!m->group) {
                m->group = 1 + __builtin_ctzll(free_groups);
                free_groups &= free_groups - 1;
            }
        }
    }
    return 0;
}

// Linux 6.6 fs/namespace.c __do_loopback clones only the selected mount
// unless MS_REC is requested. Descendants of a private alias must be copied
// to the new guest path, not made visible via every alias of the same inode.
static long copy_bind_tree(const char *source, const char *target, unsigned parent, int recurse,
                           struct guest_bind *out, unsigned limit, unsigned *size,
                           unsigned mount_flags) {
    char key[512], backing[512];
    strcpy(key, source);
    struct guest_bind *origin;
    unsigned domain;
    int rc = mount_key(key, &domain, &origin);
    if (rc)
        return rc;
    strcpy(backing, key);
    if ((rc = mount_backing(backing, domain)))
        return rc;
    if (origin && origin->unbindable)
        return -22;
    unsigned group = origin && !strcmp(origin->target, key) ? origin->group : 0;
    if (group && (parent || (!recurse && group_children(group))))
        return -95;
    if (!storage_child(backing) && !image_mount_path(backing) && !virtual_mount_path(backing) &&
        !(guest_log_volume(backing) && !strcmp(backing, "/log")))
        return -22;
    if (!mount_source(backing, 1))
        return storage_child(backing) && workspace(backing, 0) ? -20 : -2;
    unsigned count = 0;
    if (count >= limit)
        return -28;
    struct guest_bind *m = &out[count++];
    // The destination slot may be reused after an unmount. A new bind
    // must not inherit the old superblock type or flags.
    *m = (struct guest_bind){0};
    m->mount_flags = mount_flags;
    m->parent = parent;
    m->group = group;
    m->unbindable = 0;
    strcpy(m->source, backing);
    strcpy(m->target, target);
    // Stage copies beyond mount_count. No lookup will see a partial tree
    // if a translated name is too long or the table fills up.
    if (recurse) {
        unsigned start = origin ? (unsigned)(origin - fs_view->mounts) + 1 : 0;
        for (unsigned i = start; i < fs_view->mount_count; ++i) {
            const struct guest_bind *old = &fs_view->mounts[i];
            // A recursive /mnt bind under /mnt/sandbox may not clone
            // the destination's own subtree back into itself.
            if (old->parent != domain || !below(old->target, key) ||
                (strcmp(key, target) && below(target, key) && (below(old->target, target) || below(target, old->target))))
                continue;
            // MS_UNBINDABLE prunes the complete branch, including descendants
            // on which the caller never changed the propagation type.
            int skip = old->unbindable;
            for (unsigned j = start; !skip && j < i; ++j)
                if (fs_view->mounts[j].unbindable && mount_descendant(&fs_view->mounts[j], old))
                    skip = 1;
            if (skip)
                continue;
            if (parent && old->group)
                return -95;
            if (count >= limit)
                return -28;
            const char *suffix = old->target + strlen(key);
            if (strlen(target) + strlen(suffix) >= sizeof old->target)
                return -36;
            struct guest_bind *clone = &out[count++];
            *clone = *old;
            clone->mount_id = 0;
            clone->parent = parent;
            strcpy(clone->target, target);
            strcpy(clone->target + strlen(target), suffix);
        }
    }
    *size = count;
    return 0;
}

static int bind_destination(const char *target, unsigned parent) {
    char dest[512];
    strcpy(dest, target);
    int rc = mount_backing(dest, parent);
    if (rc)
        return rc;
    if (!mount_source(dest, 1))
        return storage_child(dest) && workspace(dest, 0) ? -20 : -2;
    return 0;
}

static long bind_tree(const char *source, const char *target, unsigned parent, int recurse,
                      unsigned mount_flags) {
    int rc = bind_destination(target, parent);
    if (rc)
        return rc;
    const unsigned limit = sizeof fs_view->mounts / sizeof *fs_view->mounts;
    unsigned count = 0;
    rc = copy_bind_tree(source, target, parent, recurse, fs_view->mounts + fs_view->mount_count,
                        limit - fs_view->mount_count, &count, mount_flags);
    if (!rc)
        fs_view->mount_count += count;
    return rc;
}

static int attach_typed_mount(const char *source, const char *target, unsigned kind,
                              unsigned mount_flags) {
    if (fs_view->mount_count == sizeof fs_view->mounts / sizeof *fs_view->mounts)
        return -ENOSPC;
    struct guest_bind *m = &fs_view->mounts[fs_view->mount_count++];
    *m = (struct guest_bind){0};
    strcpy(m->source, source);
    strcpy(m->target, target);
    m->mount_kind = kind;
    m->mount_flags = mount_flags;
    return 0;
}


// Bind of kernel pseudo hierarchies (cgroup, tracefs, debugfs, sysfs subtrees)
// whose backing path lives outside the storage workspace VMO tree.
unsigned debug_pseudo_statfs_magic(const char *path);

// Look up a node at a backing path, matching node sources accepted by mounts.
static const struct file *sb_node_at_result(const char *key, int *is_dir, int *error) {
    *error = 0;
    static const struct file pseudo_dir = {"/", NULL, 0, 0040555};
    const struct file *f = workspace(key, 0);
    if (!f)
        f = lookup(key);
    if (!f && storage_tree(key))
        f = import_dir_result(key, error);
    if (!f && !*error && storage_tree(key))
        f = import_wsfile_result(key, error);
    if (*error)
        return NULL;
    if (f) {
        if (is_dir)
            *is_dir = (f->mode >> 12) == 4;
        return f;
    }
    if (mount_source(key, 0) || cg_visible(key) || debug_pseudo_statfs_magic(key)) {
        if (is_dir)
            *is_dir = 1;
        return &pseudo_dir;
    }
    return NULL;
}

// Provision a missing sandbox/storage mountpoint directory chain locally.
// Idempotent: existing directories (including imported ones) are kept with
// their mode, owner and label untouched. Only runs under the guest gate.
static int sb_ws_ensure_dir(const char *dirpath) {
    if (!dirpath || dirpath[0] != '/' || !storage_tree(dirpath) || strlen(dirpath) >= 512)
        return -ENOENT;
    char part[512];
    strcpy(part, dirpath);
    for (char *s = part + 1; ; ++s) {
        if (*s != '/' && *s != 0)
            continue;
        char saved = *s;
        *s = 0;
        if (!strcmp(part, ".")) {
            *s = saved;
            continue;
        }
        const struct file *existing = lookup(part);
        if (!existing)
            existing = workspace(part, 0);
        if (!existing && storage_tree(part)) {
            int error;
            existing = import_dir_result(part, &error);
            if (error)
                return error;
        }
        if (existing) {
            if ((existing->mode >> 12) != 4)
                return -ENOTDIR;
        } else {
            int wrc = 0;
            struct file *d = workspace_result(part, WS_METADATA, &wrc);
            if (!d)
                return wrc ? wrc : -ENOMEM;
            d->mode = 0040755u;
            char parent[512];
            strcpy(parent, part);
            char *slash = strrchr(parent, '/');
            if (slash && slash != parent) {
                *slash = 0;
                int pi = param_index(workspace(parent, 0));
                int di = param_index(d);
                if (pi >= 0 && di >= 0 && params[pi].label[0]) {
                    memcpy(params[di].label, params[pi].label, sizeof params[di].label);
                    params[di].label[sizeof params[di].label - 1] = 0;
                }
            }
            if ((wrc = workspace_created(d)))
                return wrc;
        }
        *s = saved;
        if (!saved)
            break;
    }
    return 0;
}

#include "hmdfs-guest.inc"

#ifndef FL_BOARD_HMDFS
static int home_mount(const char *target, const uint64_t *x) {
    unsigned user;
    int kind = home_target(target, &user);
    if (kind < 0 || kind >= HOME_MANAGER) return -ENOSYS;
    int rc = hm_authorize();
    if (rc) return rc;
    if (x[3] != 4) return -EINVAL;
    char source[512], dest[512], options[512];
    if ((rc = pathname(source,x[0])) || (rc = getpath(options,x[4])) ||
        (rc = home_check(user,kind,source,options))) return rc;
    strcpy(dest,target);
    unsigned parent;
    struct guest_bind *at;
    if ((rc = mount_key(dest,&parent,&at))) return rc;
    if (at && !strcmp(at->target,dest)) return -EBUSY;
    if ((rc = hm_resolve(source))) return rc;
    if (!mount_source(source,1)) return -ENOENT;
    if ((rc = bind_destination(dest,parent))) return rc;
    rc = attach_typed_mount(source,dest,GM_SHAREFS,4);
    if (!rc) {
        fs_view->mounts[fs_view->mount_count-1].parent = parent;
        home_publish(&tasks->hm,user,kind,1);
    }
    return rc;
}
#endif

// Resolve namespace path components with Linux bind LOOKUP_FOLLOW semantics:
// follows both volatile workspace links and ROM links at every position selected
// by follow_last, resolves relative link targets against the link's parent
// directory, clamps .. at the guest root, and maps each prefix through
// resolve_mount so existence/type checks happen at the backing location.
// rooted=1 means absolute name already carries the fs_view->root prefix.
// provision_dst=1 is used only for bind destinations: OH appspawn mounts into a
// fresh sandbox tree where intermediate mountpoint directories (e.g.
// .../data/service/el1/public/hosts_user or startup) may not exist yet.
static int sb_resolve_path(int dirfd, const char *name, int follow_last, int allow_missing_last,
                           int rooted, char out[512], int provision_dst) {
    if (!name || !*name)
        return -ENOENT;
    if (strlen(name) >= 512)
        return -ENAMETOOLONG;
    char cur[512], todo[512], next_todo[512];
    cur[0] = 0;
    size_t blen = 0;
    if (name[0] == '/') {
        if (!rooted && fs_view->root[0]) {
            strcpy(cur, fs_view->root);
            blen = strlen(cur);
        } else if (rooted && fs_view->root[0]) {
            if (!below(name, fs_view->root))
                return -EACCES;
            strcpy(cur, fs_view->root);
            blen = strlen(cur);
            name += blen;
            if (!*name)
                name = "/";
        }
    } else {
        if (dirfd == -100) {
            const char *logical = fs_view->cwd[0] ? fs_view->cwd : "/";
            if (fs_view->root[0] && strcmp(logical, "/")) {
                if (strlen(fs_view->root) + strlen(logical) >= sizeof cur)
                    return -ENAMETOOLONG;
                strcpy(cur, fs_view->root);
                strcat(cur, logical);
            } else if (fs_view->root[0]) {
                strcpy(cur, fs_view->root);
            } else {
                strcpy(cur, logical);
            }
        } else {
            const struct file *df = by_fd(dirfd);
            if (!df)
                return -EBADF;
            if ((df->mode >> 12) != 4)
                return -ENOTDIR;
            if (strlen(df->path) >= sizeof cur)
                return -ENAMETOOLONG;
            strcpy(cur, df->path);
        }
        blen = fs_view->root[0] ? strlen(fs_view->root) : 0;
        if (blen && !below(cur, fs_view->root))
            return -EACCES;
        size_t end = strlen(cur);
        while (end > blen && cur[end - 1] == '/')
            cur[--end] = 0;
    }
    const char *pending = name;
    unsigned links = 0;
    int last_known = 0, last_is_dir = 0;
    while (1) {
        const char *p = pending;
        while (*p == '/')
            ++p;
        if (!*p)
            break;
        size_t len = strcspn(p, "/");
        const char *rest = p + len;
        pending = rest;
        const char *rscan = rest;
        while (*rscan == '/')
            ++rscan;
        int more = *rscan != 0;
        if (len == 2 && p[0] == '.' && p[1] == '.') {
            size_t n = strlen(cur);
            if (n > blen) {
                char *slash = strrchr(cur, '/');
                if (slash && (size_t)(slash - cur) >= blen)
                    *slash = 0;
                else
                    cur[blen] = 0;
            }
            last_known = 1;
            last_is_dir = 1;
            continue;
        }
        if (len == 1 && p[0] == '.') {
            continue;
        }
        size_t n = strlen(cur);
        if (n + len + 2 > sizeof cur)
            return -ENAMETOOLONG;
        cur[n] = '/';
        memcpy(cur + n + 1, p, len);
        cur[n + len + 1] = 0;
        char key[512];
        strcpy(key, cur);
        int mrc = resolve_mount(key);
        if (mrc)
            return mrc;
        const struct file *link = workspace_link(key);
        if (!link)
            link = lookup_link(key);
        if (link && (link->mode >> 12) != 10)
            link = NULL;
        if (link && (more || follow_last)) {
            if (++links > 40)
                return -ELOOP;
            if (!link->size || !link->data)
                return -ENOENT;
            size_t ls = link->size, rlen = strlen(rest);
            if (ls >= sizeof next_todo - rlen)
                return -ENAMETOOLONG;
            memcpy(next_todo, link->data, ls);
            memcpy(next_todo + ls, rest, rlen + 1);
            next_todo[ls + rlen] = 0;
            if (((const char *)link->data)[0] == '/') {
                strcpy(cur, fs_view->root);
                blen = strlen(cur);
            } else {
                cur[n] = 0;
            }
            memcpy(todo, next_todo, ls + rlen + 1);
            pending = todo;
            continue;
        }
        int is_dir = 0, error = 0;
        const struct file *node = link ? link : sb_node_at_result(key, &is_dir, &error);
        if (error)
            return error;
        if (link)
            is_dir = (link->mode >> 12) == 4;
        if (!node) {
            if (more && provision_dst && storage_tree(key)) {
                int prc = sb_ws_ensure_dir(key);
                if (prc)
                    return prc;
                last_known = 1;
                last_is_dir = 1;
                continue;
            }
            if (more || !allow_missing_last) {
                static _Atomic unsigned sb_miss_n;
                unsigned sn = atomic_fetch_add_explicit(&sb_miss_n, 1, memory_order_relaxed) + 1;
                if (sn <= 24 || !(sn & (sn - 1))) {
                    char mline[288];
                    int mw = snprintf(mline, sizeof mline,
                                      "FL_SB_MISS key=%.200s more=%d last_ok=%d tree=%d root_len=%zu n=%u\n",
                                      key, more, allow_missing_last, storage_tree(key),
                                      strlen(fs_view->root), sn);
                    if (mw > 0)
                        zx_debug_write(mline, (size_t)mw < sizeof mline ? (size_t)mw : sizeof mline - 1);
                }
                return -ENOENT;
            }
            last_known = 0;
        } else {
            if (more && !is_dir)
                return -ENOTDIR;
            last_known = 1;
            last_is_dir = is_dir;
        }
    }
    if (!cur[0])
        strcpy(out, "/");
    else {
        if (strlen(cur) >= 512)
            return -ENAMETOOLONG;
        strcpy(out, cur);
    }
    if (name[strlen(name) - 1] == '/' && strcmp(out, "/") && last_known && !last_is_dir)
        return -ENOTDIR;
    return 0;
}

static int sb_mount_source_path(int dirfd, uintptr_t ptr, char out[512]) {
    char raw[512] = "";
    int rc = pathname(raw, ptr);
    if (!rc)
        rc = sb_resolve_path(dirfd, raw, 1, 0, 0, out, 0);
    if (!rc && fs_view->root[0] && !below(out, fs_view->root))
        rc = -EACCES;
    if (rc == -ENOENT)
        sb_preexec_skip("bind-src-missing", rc, raw);
    else if (rc)
        sb_preexec_fail("bind-src", rc, raw);
    return rc;
}

static long mount_bind_general(char *source, char *target, unsigned long flags) {
    char ns_src[512], ns_dst[512], backing_src[512], backing_dst[512];
    size_t slen = strlen(source);
    if (slen >= sizeof ns_src)
        return -ENAMETOOLONG;
    strcpy(ns_src, source);
    while (slen > 1 && ns_src[slen - 1] == '/')
        ns_src[--slen] = 0;
    // Target path arrives namespace-rooted from files.c walk_root; follow its
    // symlinks per bind rules but permit a missing leaf we can provision.
    int rc = sb_resolve_path(-100, target, 1, 1, 1, ns_dst, 1);
    if (rc) {
        sb_preexec_fail("bind-dst", rc, target);
        return rc;
    }
    size_t tlen = strlen(ns_dst);
    while (tlen > 1 && ns_dst[tlen - 1] == '/')
        ns_dst[--tlen] = 0;
    if (strlen(ns_src) >= sizeof backing_src || strlen(ns_dst) >= sizeof backing_dst)
        return -ENAMETOOLONG;
    strcpy(backing_src, ns_src);
    strcpy(backing_dst, ns_dst);
    if ((rc = resolve_mount(backing_src)) || (rc = resolve_mount(backing_dst)))
        return rc;

    int src_is_dir = 0, dst_is_dir = 0;
    int source_ok = sb_node_at_result(backing_src, &src_is_dir, &rc) != NULL;
    if (rc)
        return rc;
    int target_ok = sb_node_at_result(backing_dst, &dst_is_dir, &rc) != NULL;
    if (rc)
        return rc;
    if (source_ok && !target_ok && storage_tree(backing_dst)) {
        // Pre-create the leaf with the source type (Linux mount --bind requires
        // an existing target; OH appspawn also expects file targets for hosts
        // and startup/profile). Ensure its parent chain exists first.
        if (src_is_dir) {
            if ((rc = sb_ws_ensure_dir(backing_dst)))
                return rc;
        } else {
            char parent[512];
            strcpy(parent, backing_dst);
            char *slash = strrchr(parent, '/');
            if (!slash || slash == parent)
                return -ENOENT;
            *slash = 0;
            if ((rc = sb_ws_ensure_dir(parent)))
                return rc;
            struct file *d = workspace_result(backing_dst, 1, &rc);
            if (!d)
                return rc ? rc : -ENOMEM;
            d->mode = 0100644u;
            int pi = param_index(workspace(parent, 0)), di = param_index(d);
            if (pi >= 0 && di >= 0 && params[pi].label[0]) {
                memcpy(params[di].label, params[pi].label, sizeof params[di].label);
                params[di].label[sizeof params[di].label - 1] = 0;
            }
            if ((rc = workspace_created(d)))
                return rc;
        }
        target_ok = sb_node_at_result(backing_dst, &dst_is_dir, &rc) != NULL;
        if (rc)
            return rc;
    }
    if (!source_ok || !target_ok || src_is_dir != dst_is_dir) {
        int why_type = source_ok && target_ok && src_is_dir != dst_is_dir;
        long err = why_type ? -ENOTDIR : -ENOENT;
        char msg[448];
        int w = snprintf(msg, sizeof msg,
                         "FL_BIND_FAIL why=%s src=%.120s dst=%.120s sok=%d t_ok=%d mc=%u\n",
                         why_type ? "type" : (!source_ok ? "src" : "dst"),
                         ns_src, ns_dst, source_ok, target_ok, fs_view->mount_count);
        if (w > 0)
            zx_debug_write(msg, (size_t)w < sizeof msg ? (size_t)w : sizeof msg - 1);
        if (!source_ok && target_ok)
            sb_preexec_skip("bind-src-missing", err, ns_src);
        else
            sb_preexec_fail(why_type ? "bind-type" : "bind-missing", err, ns_src);
        return err;
    }
    // For a storage directory bind preserve the source mount identity and the
    // destination propagation domain. File binds never enter bind_tree, whose
    // mount_source helper only models directory roots.
    if (src_is_dir && storage_tree(ns_src) && storage_child(ns_dst) &&
        (mount_source(backing_src, 1) || mount_restore_target(backing_src, 0))) {
        unsigned parent;
        struct guest_bind *at;
        int err = mount_key(ns_dst, &parent, &at);
        return err ? err : bind_tree(ns_src, ns_dst, parent, !!(flags & 16384UL),
                                   (unsigned)(flags & (1UL | 2 | 4 | 8 | 1024 | 2048 | (1UL << 25))));
    }
    if (below(ns_dst, ns_src) && strcmp(ns_dst, ns_src))
        return -EINVAL;
    const unsigned limit = sizeof fs_view->mounts / sizeof *fs_view->mounts;
    const unsigned base = fs_view->mount_count;
    if (base >= limit)
        return -ENOSPC;
    unsigned extra = 0;
    if (flags & 16384UL) {
        for (unsigned i = 0; i < base; ++i) {
            const struct guest_bind *old = &fs_view->mounts[i];
            if (old->parent || !below(old->target, ns_src) || !strcmp(old->target, ns_src))
                continue;
            const char *suffix = old->target + strlen(ns_src);
            if (strlen(ns_dst) + strlen(suffix) >= sizeof old->target)
                return -ENAMETOOLONG;
            ++extra;
        }
    }
    if (extra >= limit - base)
        return -ENOSPC;
    struct guest_bind entry = {0};
    entry.mount_flags = (unsigned)(flags & (1UL | 2 | 4 | 8 | 1024 | 2048 | (1UL << 25)));
    strcpy(entry.source, backing_src);
    strcpy(entry.target, ns_dst);
    fs_view->mounts[base] = entry;
    unsigned count = base + 1;
    if (flags & 16384UL) {
        for (unsigned i = 0; i < base; ++i) {
            const struct guest_bind *old = &fs_view->mounts[i];
            if (old->parent || !below(old->target, ns_src) || !strcmp(old->target, ns_src))
                continue;
            const char *suffix = old->target + strlen(ns_src);
            struct guest_bind clone = *old;
            clone.mount_id = 0;
            strcpy(clone.target, ns_dst);
            strcpy(clone.target + strlen(ns_dst), suffix);
            fs_view->mounts[count++] = clone;
        }
    }
    fs_view->mount_count = count;
    return 0;
}

// Both MS_MOVE and move_mount operate on a mounted root and keep its
// descendants. Stage the new order and names before touching the live table.
// This also handles moves to an occupied target and MOVE_MOUNT_BENEATH.
static long relocate_mount(char *source, char *target, unsigned flags) {
    if (!storage_child(source) || !storage_child(target))
        return -22;
    struct guest_bind *from = covering_mount(source, 0), *to = covering_mount(target, 0);
    if (!from || strcmp(from->target, source))
        return -22;
    if (flags & 0x100) { // MOVE_MOUNT_SET_GROUP
        if (!to || strcmp(to->target, target) || to->group || !from->group ||
            !below(to->source, from->source))
            return -22;
        if (group_children(from->group))
            return -95;
        to->group = from->group;
        to->unbindable = 0;
        return 0;
    }
    if (below(target, source))
        return -40;
    if (fs_view->root[0] && !strcmp(source, fs_view->root))
        return -16;
    if (to && to->group && strcmp(to->target, target))
        return -95;
    int beneath = !!(flags & 0x200);
    if (beneath && (!to || strcmp(to->target, target) || below(source, target) ||
                    !strcmp(target, fs_view->root)))
        return -22;
    if (beneath) {
        struct guest_bind *parent = NULL;
        for (struct guest_bind *m = fs_view->mounts; m < to; ++m)
            if (!m->parent && below(target, m->target))
                parent = m;
        if (!parent || parent->group)
            return -22;
    }
    char dest[512];
    strcpy(dest, target);
    int rc = mount_backing(dest, 0);
    if (rc)
        return rc;
    if (!mount_source(dest, 1))
        return -2;
    unsigned size = fs_view->mount_count;
    struct guest_bind *tmp = malloc(size * sizeof *tmp);
    if (!tmp)
        return -12;
    unsigned count = 0;
    for (unsigned i = 0; i <= size; ++i) {
        struct guest_bind *m = fs_view->mounts + i;
        if (beneath ? m == to : i == size) {
            for (struct guest_bind *old = from; old < fs_view->mounts + size; ++old) {
                if (old != from && !mount_descendant(from, old))
                    continue;
                const char *suffix = old->target + strlen(source);
                if (strlen(target) + strlen(suffix) >= sizeof old->target) {
                    free(tmp);
                    return -36;
                }
                tmp[count] = *old;
                strcpy(tmp[count].target, target);
                strcpy(tmp[count++].target + strlen(target), suffix);
            }
        }
        if (i < size && m != from && !mount_descendant(from, m))
            tmp[count++] = *m;
    }
    memcpy(fs_view->mounts, tmp, size * sizeof *tmp);
    reset_mount_index();
    free(tmp);
    return 0;
}

static int walk_root(int, char [512], int, int);

enum mount_path_type { MOUNT_ABSOLUTE, MOUNT_RELATIVE, MOUNT_EMPTY };
static int mount_at_path(char path[512], int dirfd, uintptr_t ptr, int empty, int follow,
                         enum mount_path_type *kind) {
    int rc = pathname(path, ptr);
    if (rc)
        return rc;
    if (kind)
        *kind = !*path ? MOUNT_EMPTY : *path == '/' ? MOUNT_ABSOLUTE : MOUNT_RELATIVE;
    if (!*path) {
        if (!empty)
            return -2;
        strcpy(path, ".");
    }
    rc = follow ? guest_mount_path(dirfd, path) : walk_root(dirfd, path, 0, 0);
    if (rc)
        return rc;
    if (fs_view->root[0] && !below(path, fs_view->root))
        return -13;
    return 0;
}

#include "open-tree.inc"

static long mount_change_at(long nr, uint64_t *x) {
    char target[512];
    int rc;
    if (nr == FL_move_mount) {
        if (!guest_mount_capable())
            return -1;
        unsigned flags = x[4];
        if ((flags & ~0x377U) || (flags & 0x300) == 0x300)
            return -22;
        char source[512];
        enum mount_path_type from, to;
        if ((rc = mount_at_path(source, x[0], x[1], flags & 4, flags & 1, &from)) ||
            (rc = mount_at_path(target, x[2], x[3], flags & 64, flags & 16, &to)))
            return rc;
        if (to != MOUNT_ABSOLUTE && mount_file_detached((int)x[2]))
            return -95;
        struct guest_mount_file *detached = mount_file_detached((int)x[0]);
        if (detached && from != MOUNT_ABSOLUTE) {
            if (from != MOUNT_EMPTY)
                return -95;
            return attach_mount_file(detached, target, flags);
        }
        return relocate_mount(source, target, flags);
    }

    // Linux 6.6 mount_attr version zero. Unknown extension bytes must be
    // zero. The private table implements propagation changes. Attribute
    // enforcement needs inode/open/exec support and must never be faked.
    struct { uint64_t set, clear, propagation, userns; } attr;
    unsigned flags = x[2];
    if (flags & ~0x9900U)
        return -22;
    if (x[4] > 4096)
        return -7;
    if (x[4] < sizeof attr)
        return -22;
    if (!guest_mount_capable())
        return -1;
    if (__arch_copy_from_user(&attr, (void *)x[3], sizeof attr))
        return -14;
    for (size_t i = sizeof attr; i < x[4];) {
        unsigned char tail[64];
        size_t bytes = x[4] - i;
        if (bytes > sizeof tail)
            bytes = sizeof tail;
        if (__arch_copy_from_user(tail, (void *)(x[3] + i), bytes))
            return -14;
        for (size_t j = 0; j < bytes; ++j)
            if (tail[j])
                return -7;
        i += bytes;
    }
    if (!attr.set && !attr.clear && !attr.propagation)
        return 0;
    uint64_t type = attr.propagation, atime = attr.set & 0x70;
    if ((type & ~0x1e0000ULL) || (type & (type - 1)) ||
        ((attr.set | attr.clear) & ~0x3000ffULL) ||
        (((attr.set | attr.clear) & 0x70) && (attr.clear & 0x70) != 0x70) ||
        (atime && atime != 16 && atime != 32) || (attr.clear & 0x100000))
        return -22;
    if (attr.set || attr.clear)
        return -95;
    enum mount_path_type kind;
    if ((rc = mount_at_path(target, x[0], x[1], flags & 0x1000, !(flags & 0x100), &kind)))
        return rc;
    struct guest_mount_file *detached = mount_file_detached((int)x[0]);
    if (detached && kind != MOUNT_ABSOLUTE)
        return detached_propagation(detached, target, type, flags & 0x8000);
    if (!strcmp(target, "/") && type == (1UL << 19) && (flags & 0x8000))
        return slave_root();
    struct guest_bind *at;
    unsigned parent;
    if ((rc = mount_key(target, &parent, &at)))
        return rc;
    if (!at || strcmp(at->target, target))
        return -22;
    return propagation_change(at, type, flags & 0x8000);
}

// Existing synthetic superblocks. Attach them to the current namespace
// and preserve the mount through unshare/fork. Only the options implemented
// by the process view are accepted.
static const char *pseudo_type(const char *target) {
    if (!strcmp(target, "/proc")) return "proc";
    if (!strcmp(target, "/sys")) return "sysfs";
    if (!strcmp(target, "/config")) return "configfs";
    return NULL;
}
int guest_hidepid(void) {
    struct guest_bind *m = covering_mount("/proc", 0);
    return m && !strcmp(m->source, "/proc") && !strcmp(m->target, "/proc");
}
static int mount_pseudo(char *target, const uint64_t *x) {
    // configfs and sysfs are single-superblock filesystems whose vfsmounts can
    // be stacked repeatedly; proc mount stacking at an occupied target stays busy.
    if (!guest_mount_capable() || (*fs_view->root && !strcmp(target, "/proc")))
        return -EPERM;
    char type[512], options[512] = {0};
    int rc = getpath(type, x[2]);
    if (!rc && x[4])
        rc = getpath(options, x[4]);
    if (rc)
        return rc;
    const unsigned long generic = 32768UL | 1UL | 2 | 4 | 8 | 1024 | 2048 | (1UL << 21) | (1UL << 24);
    unsigned long allowed = generic | (!strcmp(target, "/config") ? storage_flags(target) : 0);
    if (strcmp(type, pseudo_type(target)) || (x[3] & ~allowed))
        return -EOPNOTSUPP;
    if (!strcmp(type, "proc")) {
        if (strcmp(options, "gid=3009,hidepid=2") && strcmp(options, "hidepid=2,gid=3009"))
            return -EOPNOTSUPP;
    } else if (*options)
        return -EOPNOTSUPP;
    if (!strcmp(type, "proc") && mount_busy(target))
        return -EBUSY;
#ifdef FL_CORE_IMAGES
    if (!strcmp(type, "configfs") && (rc = bundle_config_mount()))
        return rc;
#endif
    return attach_typed_mount(target, target, GM_BIND, (unsigned)x[3]);
}

// Attach the pre-provisioned VMO trees once, before init creates its
// child mounts. Existing entries are the boot directory seed, not an
// arbitrary directory overlay. Do not let a second mount hide live mounts.
static int mount_boot_tmpfs(char *target, const uint64_t *x) {
    if (!guest_mount_capable())
        return -EPERM;
    if (*fs_view->root)
        return -EPERM;
    char type[512], options[512];
    int rc = getpath(type, x[2]);
    if (rc)
        return rc;
    if (strcmp(type, "tmpfs") || (x[3] & ~32768UL) != storage_flags(target) || !x[4])
        return -EOPNOTSUPP;
    if ((rc = getpath(options, x[4])))
        return rc;
    if (strcmp(options, "mode=0755"))
        return -EOPNOTSUPP;
    if (mount_busy(target))
        return -EBUSY;
    struct guest_bind *at = covering_mount(target, 0);
    if (at && (at->group || strcmp(at->source, at->target)))
        return -EOPNOTSUPP;
    return bind_tree(target, target, 0, 0, 0);
}

// Huawei memmgrservice.cfg mounts two empty tmpfs directories during boot.
// Adopt the empty VMO directory as its filesystem root. Do not silently
// overlay an existing subtree or accept options we cannot enforce.
static int mount_guest_shm(char *target, const uint64_t *x) {
    if (!guest_mount_capable())
        return -EPERM;
    char type[512], options[512];
    int rc = getpath(type, x[2]);
    if (rc)
        return rc;
    if (strcmp(type, "tmpfs") || (x[3] & ~32768UL) != (2 | 8) || !x[4])
        return -EOPNOTSUPP;
    if ((rc = getpath(options, x[4])))
        return rc;
    if (strcmp(options, "size=1G"))
        return -EOPNOTSUPP;
    struct file *root = workspace(target, 0);
    if (!root)
        return -ENOENT;
    if (root->mode >> 12 != 4)
        return -ENOTDIR;
    struct guest_bind *parent = covering_mount(target, 0);
    if ((parent && (strcmp(parent->target, "/mnt") || strcmp(parent->source, "/mnt") ||
                    parent->group)) || usage[shm_pool(target)].files != 1)
        return -EBUSY;
    rc = bind_tree(target, target, 0, 0, 0);
    if (!rc) {
        root->mode = 0041777;
        publish_dir(root);
    }
    return rc;
}

static char general_tmpfs_roots[32][512];
static unsigned general_tmpfs_count;
static int general_tmpfs_child(const char *path) {
    for (unsigned i = 0; i < general_tmpfs_count; ++i)
        if (below(path, general_tmpfs_roots[i]))
            return 1;
    return 0;
}

// General tmpfs mount on a directory not pre-provisioned as a boot tmpfs pool.
// Mount-over is allowed per Linux: later mounts stack over earlier ones.
static int mount_tmpfs_general(char *target, const uint64_t *x) {
    if (!guest_mount_capable() || *fs_view->root)
        return -EPERM;
    char type[512], options[512] = {0};
    int rc = getpath(type, x[2]);
    if (!rc && x[4])
        rc = getpath(options, x[4]);
    if (rc)
        return rc;
    if (strcmp(type, "tmpfs") ||
        (x[3] & ~(32768UL | 1UL | 2 | 4 | 8 | 16 | 32 | 1024 | 2048)))
        return -EOPNOTSUPP;
    if (x[3] & 32UL) {
        struct guest_bind *m = covering_mount(target, 0);
        return m && !strcmp(m->target, target) ? 0 : -EINVAL;
    }
    if (!mount_source(target, 1) && !workspace(target, 0) && !cg_visible(target) &&
        !lookup(target))
        return -ENOENT;
    for (char *s = options; *s;) {
        char *comma = strchr(s, ',');
        if (comma)
            *comma = 0;
        char *v = strchr(s, '=');
        if (v)
            *v = 0;
        if (!v || !v[1]) {
            if (strcmp(s, "ro") && strcmp(s, "rw") && strcmp(s, "sync") && strcmp(s, "async") &&
                strcmp(s, "noatime") && strcmp(s, "nodiratime") && strcmp(s, "relatime") &&
                strcmp(s, "nosuid") && strcmp(s, "suid") && strcmp(s, "nodev") &&
                strcmp(s, "noexec") && strcmp(s, "exec"))
                return -EOPNOTSUPP;
        } else if (!strcmp(s, "mode") || !strcmp(s, "uid") || !strcmp(s, "gid")) {
            char maxch = strcmp(s, "mode") ? '9' : '7';
            for (char *p = v + 1; *p; ++p)
                if (*p < '0' || *p > maxch)
                    return -EINVAL;
        } else if (strncmp(s, "size=", 5) && strncmp(s, "nr_inodes=", 10) &&
                   strncmp(s, "context=", 8) && strncmp(s, "mpol=", 5))
            return -EOPNOTSUPP;
        if (!comma)
            break;
        s = comma + 1;
    }
    rc = attach_typed_mount(target, target, GM_TMPFS, (unsigned)x[3]);
    if (!rc && general_tmpfs_count < sizeof general_tmpfs_roots / sizeof *general_tmpfs_roots) {
        int found = 0;
        for (unsigned i = 0; i < general_tmpfs_count; ++i)
            if (!strcmp(general_tmpfs_roots[i], target))
                found = 1;
        if (!found)
            strcpy(general_tmpfs_roots[general_tmpfs_count++], target);
    }
    return rc;
}

int boot_mount_metadata(void) {
    if (!guest_mount_capable())
        return -EPERM;
#ifdef FL_CORE_IMAGES
    // Back /metadata with the shared native ext4 volume (/fl-secure/metadata)
    // via GM_EXT4 RPC mounts, not a per-process GM_TMPFS workspace.
    extern int sec_metadata_boot_mount(void);
    return sec_metadata_boot_mount();
#else
    struct file *root = workspace("/metadata", 0);
    if (!root) {
        root = workspace("/metadata", WS_METADATA);
        if (root) {
            root->mode = 0040755;
            (void)workspace_created(root);
        }
    }
    int have = 0;
    for (unsigned i = 0; i < general_tmpfs_count; ++i)
        if (!strcmp(general_tmpfs_roots[i], "/metadata"))
            have = 1;
    if (!have) {
        if (general_tmpfs_count >= sizeof general_tmpfs_roots / sizeof *general_tmpfs_roots)
            return -ENOSPC;
        strcpy(general_tmpfs_roots[general_tmpfs_count++], "/metadata");
    }
    if (!covering_mount("/metadata", 0))
        return attach_typed_mount("/metadata", "/metadata", GM_TMPFS, 2 | 8);
    return 0;
#endif
}

static long change_mount(long nr, uint64_t *x, char *target) {
    if (!guest_mount_capable())
        return -1;
    unsigned long raw_flags = x[3];
    int remount_bind = nr == FL_mount && (raw_flags & (32UL | 4096UL)) == (32UL | 4096UL);
    if (!remount_bind && !storage_child(target) && !boot_tmpfs_root(target) && !pseudo_type(target) &&
        !covering_mount(target, 0) && !cg_visible(target) && !lookup(target))
        return -30;
    int rc;
    if (fs_view->root[0] && !below(target, fs_view->root))
        return -13;
    unsigned long flags = raw_flags;
    if ((flags & 0xffff0000UL) == 0xc0ed0000UL)
        flags &= 0xffffUL;
    flags &= ~32768UL; // MS_SILENT
    if (remount_bind) {
        // Linux MS_REMOUNT|MS_BIND updates only the vfsmount flags on the topmost
        // mount at target; it never remounts the backing superblock.
        const unsigned long mnt_mask = 1UL | 2 | 4 | 8 | 1024 | 2048 | (1UL << 25);
        if (flags & ~(32UL | 4096UL | 16384UL | mnt_mask))
            return -EINVAL;
        if (fs_view->root[0] && !below(target, fs_view->root))
            return -13;
        if (strcmp(target, "/") && !mount_source(target, 0) && !lookup(target) &&
            !workspace(target, 0) && !cg_visible(target))
            return -2;
        struct guest_bind *at = NULL;
        unsigned parent = 0;
        if ((rc = mount_key(target, &parent, &at)))
            return rc;
        if (!at || strcmp(at->target, target)) {
            if (strcmp(target, "/"))
                return -EINVAL;
            if (flags & 16384UL)
                for (unsigned i = 0; i < fs_view->mount_count; ++i)
                    if (!fs_view->mounts[i].parent)
                        fs_view->mounts[i].mount_flags =
                            (fs_view->mounts[i].mount_flags & ~(unsigned)mnt_mask) |
                            ((unsigned)flags & (unsigned)mnt_mask);
            return 0;
        }
        at->mount_flags = (at->mount_flags & ~(unsigned)mnt_mask) | ((unsigned)flags & (unsigned)mnt_mask);
        if (flags & 16384UL)
            for (struct guest_bind *m = at + 1; m < fs_view->mounts + fs_view->mount_count; ++m)
                if (mount_descendant(at, m))
                    m->mount_flags = at->mount_flags;
        return 0;
    }
    // Linux dispatches MS_BIND before propagation changes. OH init passes
    // MS_PRIVATE in the same call for a private sandbox mount.
    if ((flags & 4096) && (flags & (1UL << 18)))
        flags &= ~(1UL << 18);
    char source[512];
    // As in Linux path_mount/do_loopback, read the bind source once.
    // sb_mount_source_path follows links, enforces the guest root and
    // checks every component. A second walk reread mutable user memory.
    if (nr == FL_mount && flags == 8192) {
        if ((rc = mount_at_path(source, -100, x[0], 0, 1, NULL)))
            return rc;
        return relocate_mount(source, target, 0);
    }
    if (nr == FL_mount && (flags & 4096) && !(flags & (8192 | 32))) {
        if ((rc = sb_mount_source_path(-100, x[0], source)))
            return rc;
        rc = hm_bind(source, target, flags);
        if (rc != -ENOSYS)
            return rc;
#ifndef FL_BOARD_HMDFS
        unsigned user;
        int home = home_target(target, &user);
        if (home >= HOME_MANAGER && flags == 0x5000 && !hm_authorize() &&
            !home_check(user, home, source, NULL)) {
            // The docs root and its source can both be shared. Publish this
            // peer at the canonical path, then mirror it to other namespaces
            // via home_translate. A group inside another group is not a
            // valid key for the flat per-process mount table.
            rc = bind_tree(source, target, 0, 1, 0);
            if (!rc) home_publish(&tasks->hm,user,home,1);
            return rc;
        }
#endif
        return mount_bind_general(source, target, flags & ~(32UL | 32768UL));
    }
    unsigned parent;
    struct guest_bind *at;
#ifndef FL_BOARD_HMDFS
    unsigned user;
    int home = nr == FL_umount2 ? home_target(target, &user) : -1;
#endif
    if ((rc = mount_key(target, &parent, &at)))
        return rc;
    if (at && strcmp(target, at->target))
        at = NULL;
    if (nr == FL_umount2) {
        unsigned kind = at ? at->mount_kind : 0;
        char unmounted[512];
        unmounted[0] = 0;
        if (at)
            strcpy(unmounted, at->target);
        rc = detach_mount(at, x[1]);
#ifndef FL_BOARD_HMDFS
        if (!rc && home >= 0 && !hm_authorize())
            home_publish(&tasks->hm,user,home,0);
#endif
        if (!rc && kind == GM_CGROUP && unmounted[0]) {
            int still = 0;
            for (unsigned i = 0; i < fs_view->mount_count; ++i)
                if (fs_view->mounts[i].mount_kind == GM_CGROUP &&
                    !strcmp(fs_view->mounts[i].target, unmounted))
                    still = 1;
            if (!still)
                cg_remove_mount_rec(unmounted);
        }
        return rc;
    }
    int recurse = !!(flags & 16384UL);
    flags &= ~16384UL;
    if (flags == (1UL << 20) || flags == (1UL << 18) ||
        flags == (1UL << 19) || flags == (1UL << 17))
        return propagation_change(at, flags, recurse);
    if (flags != 4096 || !storage_child(target))
        return -95;
    return bind_tree(source, target, parent, recurse, (unsigned)flags & (1UL | 2 | 4 | 8 | 1024 | 2048 | (1UL << 25)));
}
