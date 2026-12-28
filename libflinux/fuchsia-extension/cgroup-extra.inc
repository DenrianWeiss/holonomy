// SPDX-License-Identifier: GPL-2.0-only
// Controller interface files for v1 mounts and the unified cgroup2 hierarchy.
// Modelled after Starnix cgroupfs file nodes backed by per-cgroup controller state
// and Linux 6.6 kernel/cgroup/{cgroup,cpuset,pids,freezer}.c and security/device_cgroup.c.

#define CG_MEM_LIMIT_DEFAULT 9223372036854771712ULL
#define DEV_TYPE_BLOCK 1u
#define DEV_TYPE_CHAR 2u
#define DEV_TYPE_ALL 3u

enum { FF_V1_ONLY = 1, FF_V2_ONLY = 2, FF_ROOT_ONLY = 4, FF_NOT_ROOT = 8 };

enum {
    CF_PROCS, CF_TASKS, CF_CLONE, CF_NOTIFY, CF_SANE,
    CF_MEM_MAX, CF_MEM_LIMIT, CF_MEM_HIGH, CF_MEM_LOW, CF_MEM_MIN, CF_MEM_CURRENT,
    CF_MEM_USAGE, CF_MEM_SOFT, CF_MEM_FAILCNT, CF_MEM_MAX_USAGE, CF_MEM_STAT, CF_MEM_OOM,
    CF_MEM_PLEVEL, CF_MEM_PRESSURE, CF_MEM_EVENTS, CF_MEM_EVENTS_LOCAL, CF_MEM_SWAPPINESS,
    CF_MEM_MOVE_CHARGE, CF_EVENT_CONTROL,
    CF_MEM_NAME, CF_MEM_SCORE, CF_MEM_ZSWAPD, CF_MEM_ANON_WMARK,
    CF_PIDS_MAX, CF_PIDS_CURRENT, CF_PIDS_EVENTS, CF_PIDS_DENIED,
    CF_CPU_SHARES, CF_CPU_BOOST, CF_CPU_VIP, CF_CPU_UCLAT, CF_CPU_UCMIN, CF_CPU_UCMAX,
    CF_CPU_TS_EXEMPT, CF_CPU_TS_MAXD, CF_CPU_TS_PCT, CF_CPU_CFS_PERIOD, CF_CPU_CFS_QUOTA,
    CF_CPU_RT_PERIOD, CF_CPU_RT_RUNTIME, CF_CPU_RT_DOWN, CF_CPU_RT_NICE, CF_CPU_STAT, CF_CPU_MAX,
    CF_CS_CPUS, CF_CS_MEMS, CF_CS_EFF_CPUS, CF_CS_EFF_MEMS,
    CF_FRZ_STATE, CF_FRZ_SELF, CF_FRZ_PARENT,
    CF_WS_STATE, CF_WS_DATA, CF_WS_DFXINFO, CF_WS_DFXERROR, CF_WS_CLEARREC, CF_WS_CLEARYOUNG,
    CF_BLK_WEIGHT, CF_BLK_BFQ_WEIGHT, CF_BLK_WEIGHT_DEV, CF_BLK_RD_BPS, CF_BLK_WR_BPS,
    CF_BLK_RD_IOPS, CF_BLK_WR_IOPS, CF_BLK_STAT, CF_BLK_IO_SBYTES, CF_BLK_RESET,
    CF_DEV_ALLOW, CF_DEV_DENY, CF_DEV_LIST,
    CF_STUNE_BOOST, CF_STUNE_PREFER,
    CF_V2_CONTROLLERS, CF_V2_SUBTREE, CF_V2_TYPE, CF_V2_THREADS, CF_V2_EVENTS, CF_V2_STAT,
    CF_V2_MAX_DEPTH, CF_V2_MAX_DESC, CF_V2_FREEZE, CF_IO_STAT,
    CF_PIDS_PEAK, CF_COUNT
};

struct cg_fdef {
    const char *name, *alt;
    unsigned bit, flags, mode;
};

#define MODE_RO 0100444u
#define MODE_RW 0100644u
#define MODE_WO 0100200u

static const struct cg_fdef cg_fdefs[CF_COUNT] = {
    [CF_PROCS] = {"cgroup.procs", 0, 0, 0, MODE_RW},
    [CF_TASKS] = {"tasks", 0, 0, 0, MODE_RW},
    [CF_CLONE] = {"cgroup.clone_children", 0, 0, 0, MODE_RW},
    [CF_NOTIFY] = {"notify_on_release", 0, 0, 0, MODE_RW},
    [CF_SANE] = {"cgroup.sane_behavior", 0, 0, FF_V1_ONLY | FF_ROOT_ONLY, MODE_RO},

    [CF_MEM_MAX] = {"memory.max", 0, FB_MEMORY, 0, MODE_RW},
    [CF_MEM_LIMIT] = {"memory.limit_in_bytes", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_HIGH] = {"memory.high", 0, FB_MEMORY, 0, MODE_RW},
    [CF_MEM_LOW] = {"memory.low", 0, FB_MEMORY, 0, MODE_RW},
    [CF_MEM_MIN] = {"memory.min", 0, FB_MEMORY, 0, MODE_RW},
    [CF_MEM_CURRENT] = {"memory.current", 0, FB_MEMORY, 0, MODE_RO},
    [CF_MEM_USAGE] = {"memory.usage_in_bytes", 0, FB_MEMORY, FF_V1_ONLY, MODE_RO},
    [CF_MEM_SOFT] = {"memory.soft_limit_in_bytes", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_FAILCNT] = {"memory.failcnt", 0, FB_MEMORY, FF_V1_ONLY, MODE_RO},
    [CF_MEM_MAX_USAGE] = {"memory.max_usage_in_bytes", 0, FB_MEMORY, FF_V1_ONLY, MODE_RO},
    [CF_MEM_STAT] = {"memory.stat", 0, FB_MEMORY, 0, MODE_RO},
    [CF_MEM_OOM] = {"memory.oom_control", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_PLEVEL] = {"memory.pressure_level", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_PRESSURE] = {"memory.pressure", 0, FB_MEMORY, 0, MODE_RW},
    [CF_MEM_EVENTS] = {"memory.events", "memory.event", FB_MEMORY, 0, MODE_RO},
    [CF_MEM_EVENTS_LOCAL] = {"memory.events.local", 0, FB_MEMORY, 0, MODE_RO},
    [CF_MEM_SWAPPINESS] = {"memory.swappiness", 0, FB_MEMORY, 0, MODE_RW},
    [CF_MEM_MOVE_CHARGE] = {"memory.move_charge_at_immigrate", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_NAME] = {"memory.name", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_SCORE] = {"memory.app_score", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_ZSWAPD] = {"memory.zswapd_single_memcg_param", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},
    [CF_MEM_ANON_WMARK] = {"memory.avail_lru_anon_wmark", 0, FB_MEMORY, FF_V1_ONLY | FF_ROOT_ONLY, MODE_RW},
    [CF_EVENT_CONTROL] = {"cgroup.event_control", 0, FB_MEMORY, FF_V1_ONLY, MODE_RW},

    [CF_PIDS_PEAK] = {"pids.peak", 0, FB_PIDS, FF_NOT_ROOT, MODE_RO},
    [CF_PIDS_MAX] = {"pids.max", 0, FB_PIDS, FF_NOT_ROOT, MODE_RW},
    [CF_PIDS_CURRENT] = {"pids.current", 0, FB_PIDS, FF_NOT_ROOT, MODE_RO},
    [CF_PIDS_EVENTS] = {"pids.events", 0, FB_PIDS, FF_NOT_ROOT, MODE_RO},
    [CF_PIDS_DENIED] = {"pids.fork_denied", 0, FB_PIDS, FF_V1_ONLY | FF_NOT_ROOT, MODE_RW},

    [CF_CPU_SHARES] = {"cpu.shares", 0, FB_CPU, FF_V1_ONLY, MODE_RW},
    [CF_CPU_BOOST] = {"cpu.boost", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_VIP] = {"cpu.vip_prio", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_UCLAT] = {"cpu.uclamp.latency_sensitive", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_UCMIN] = {"cpu.uclamp.min", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_UCMAX] = {"cpu.uclamp.max", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_TS_EXEMPT] = {"cpu.timer_slack_exempt_ms", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_TS_MAXD] = {"cpu.timer_slack_max_delay_ms", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_TS_PCT] = {"cpu.timer_slack_pct", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_CFS_PERIOD] = {"cpu.cfs_period_us", 0, FB_CPU, FF_V1_ONLY, MODE_RW},
    [CF_CPU_CFS_QUOTA] = {"cpu.cfs_quota_us", 0, FB_CPU, FF_V1_ONLY, MODE_RW},
    [CF_CPU_RT_PERIOD] = {"cpu.rt_period_us", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_RT_RUNTIME] = {"cpu.rt_runtime_us", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_RT_DOWN] = {"cpu.rt_downgrade_enable", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_RT_NICE] = {"cpu.rt_downgrade_nice", 0, FB_CPU, 0, MODE_RW},
    [CF_CPU_STAT] = {"cpu.stat", 0, FB_CPU, 0, MODE_RO},
    [CF_CPU_MAX] = {"cpu.max", 0, FB_CPU, FF_V2_ONLY, MODE_RW},

    [CF_CS_CPUS] = {"cpuset.cpus", "cpus", FB_CPUSET, 0, MODE_RW},
    [CF_CS_MEMS] = {"cpuset.mems", "mems", FB_CPUSET, 0, MODE_RW},
    [CF_CS_EFF_CPUS] = {"cpuset.effective_cpus", "effective_cpus", FB_CPUSET, 0, MODE_RO},
    [CF_CS_EFF_MEMS] = {"cpuset.effective_mems", "effective_mems", FB_CPUSET, 0, MODE_RO},

    [CF_FRZ_STATE] = {"freezer.state", 0, FB_FREEZER, 0, MODE_RW},
    [CF_FRZ_SELF] = {"freezer.self_freezing", 0, FB_FREEZER, 0, MODE_RO},
    [CF_FRZ_PARENT] = {"freezer.parent_freezing", 0, FB_FREEZER, 0, MODE_RO},

    [CF_WS_STATE] = {"workingset.state", 0, FB_WORKSET, 0, MODE_RW},
    [CF_WS_DATA] = {"workingset.data", 0, FB_WORKSET, 0, MODE_RO},
    [CF_WS_DFXINFO] = {"workingset.dfxinfo", 0, FB_WORKSET, 0, MODE_RO},
    [CF_WS_DFXERROR] = {"workingset.dfxerror", 0, FB_WORKSET, 0, MODE_RO},
    [CF_WS_CLEARREC] = {"workingset.clearRecord", 0, FB_WORKSET, 0, MODE_WO},
    [CF_WS_CLEARYOUNG] = {"workingset.clearYoung", 0, FB_WORKSET, 0, MODE_WO},

    [CF_BLK_WEIGHT] = {"blkio.weight", 0, FB_BLKIO, 0, MODE_RW},
    [CF_BLK_BFQ_WEIGHT] = {"blkio.bfq.weight", 0, FB_BLKIO, 0, MODE_RW},
    [CF_BLK_WEIGHT_DEV] = {"blkio.weight_device", 0, FB_BLKIO, 0, MODE_RW},
    [CF_BLK_RD_BPS] = {"blkio.throttle.read_bps_device", 0, FB_BLKIO, 0, MODE_RW},
    [CF_BLK_WR_BPS] = {"blkio.throttle.write_bps_device", 0, FB_BLKIO, 0, MODE_RW},
    [CF_BLK_RD_IOPS] = {"blkio.throttle.read_iops_device", 0, FB_BLKIO, 0, MODE_RW},
    [CF_BLK_WR_IOPS] = {"blkio.throttle.write_iops_device", 0, FB_BLKIO, 0, MODE_RW},
    [CF_BLK_STAT] = {"blkio.stat", 0, FB_BLKIO, 0, MODE_RO},
    [CF_BLK_IO_SBYTES] = {"blkio.io_service_bytes", 0, FB_BLKIO, 0, MODE_RO},
    [CF_BLK_RESET] = {"blkio.reset_stats", 0, FB_BLKIO, 0, MODE_WO},

    [CF_DEV_ALLOW] = {"devices.allow", 0, FB_DEVICES, FF_V1_ONLY, MODE_WO},
    [CF_DEV_DENY] = {"devices.deny", 0, FB_DEVICES, FF_V1_ONLY, MODE_WO},
    [CF_DEV_LIST] = {"devices.list", 0, FB_DEVICES, FF_V1_ONLY, MODE_RO},

    [CF_STUNE_BOOST] = {"stune.boost", "schedtune.boost", FB_STUNE, 0, MODE_RW},
    [CF_STUNE_PREFER] = {"stune.schedtune.prefer_idle", "stune.prefer_idle", FB_STUNE, 0, MODE_RW},

    [CF_V2_CONTROLLERS] = {"cgroup.controllers", 0, 0, FF_V2_ONLY, MODE_RO},
    [CF_V2_SUBTREE] = {"cgroup.subtree_control", 0, 0, FF_V2_ONLY, MODE_RW},
    [CF_V2_TYPE] = {"cgroup.type", 0, 0, FF_V2_ONLY, MODE_RW},
    [CF_V2_THREADS] = {"cgroup.threads", 0, 0, FF_V2_ONLY, MODE_RW},
    [CF_V2_EVENTS] = {"cgroup.events", 0, 0, FF_V2_ONLY, MODE_RO},
    [CF_V2_STAT] = {"cgroup.stat", 0, 0, FF_V2_ONLY, MODE_RO},
    [CF_V2_MAX_DEPTH] = {"cgroup.max.depth", 0, 0, FF_V2_ONLY, MODE_RW},
    [CF_V2_MAX_DESC] = {"cgroup.max.descendants", 0, 0, FF_V2_ONLY, MODE_RW},
    [CF_V2_FREEZE] = {"cgroup.freeze", 0, 0, FF_V2_ONLY, MODE_RW},
    [CF_IO_STAT] = {"io.stat", 0, FB_BLKIO, FF_V2_ONLY, MODE_RO},
};
#undef MODE_RO
#undef MODE_RW
#undef MODE_WO

_Static_assert(CF_COUNT < CG_NODE_SLOTS, "cgroup node slots cover all interface files");

static int cg_file_visible(const struct cg_tree *c, const struct cg_mount_rec *m,
                           unsigned group, int fid) {
    const struct cg_fdef *f = &cg_fdefs[fid];
    if (!group && (f->flags & FF_NOT_ROOT))
        return 0;
    if (m->v2) {
        if (f->flags & FF_V1_ONLY)
            return 0;
        if (f->bit && !(m->kind_mask & f->bit))
            return 0;
        if (group && f->bit) {
            unsigned parent = c->groups[group].parent;
            if (parent >= c->capacity || !(c->groups[parent].subtree_control & f->bit))
                return 0;
        }
        return 1;
    }
    if (f->flags & FF_V2_ONLY)
        return 0;
    if ((f->flags & FF_ROOT_ONLY) && group)
        return 0;
    if (f->bit && !(m->kind_mask & f->bit))
        return 0;
    return 1;
}

static int cg_find_file(const struct cg_tree *c, const struct cg_mount_rec *m, unsigned group,
                        const char *leaf) {
    for (int i = 0; i < CF_COUNT; ++i) {
        if (!cg_file_visible(c, m, group, i))
            continue;
        if (!strcmp(leaf, cg_fdefs[i].name) ||
            (cg_fdefs[i].alt && !strcmp(leaf, cg_fdefs[i].alt)))
            return i;
        if (i == CF_CS_EFF_CPUS && !strcmp(leaf, "cpuset.cpus.effective"))
            return i;
        if (i == CF_CS_EFF_MEMS && !strcmp(leaf, "cpuset.mems.effective"))
            return i;
    }
    return -1;
}

static int cg_dir_entry(struct cg_tree *c, const struct cg_mount_rec *m, unsigned group,
                        unsigned index, const char **name, unsigned *type) {
    unsigned nfiles = 0;
    for (int i = 0; i < CF_COUNT; ++i)
        if (cg_file_visible(c, m, group, i))
            ++nfiles;
    if (index < nfiles) {
        for (int i = 0; i < CF_COUNT; ++i) {
            if (!cg_file_visible(c, m, group, i))
                continue;
            if (index--)
                continue;
            *name = m->noprefix && cg_fdefs[i].alt ? cg_fdefs[i].alt : cg_fdefs[i].name;
            *type = 8;
            return 1;
        }
        return 0;
    }
    unsigned want = index - nfiles, seen = 0;
    for (unsigned i = 1; i < *c->used && i < c->capacity; ++i) {
        struct cg_group *g = c->groups + i;
        if (!g->serial || g->parent != group)
            continue;
        if (seen++ == want) {
            const char *leaf = strrchr(g->path, '/');
            *name = leaf ? leaf + 1 : g->path;
            *type = 4;
            return 1;
        }
    }
    return 0;
}

static void cg_group_defaults(struct cg_tree *c, unsigned id, unsigned parent,
                              const char *rel, unsigned mode, unsigned v2) {
    struct cg_group *g = c->groups + id;
    struct psi_stats root_psi = g->psi;
    *g = (struct cg_group){0};
    g->parent = parent;
    if (id == 0)
        g->psi = root_psi;
    g->max = UINT32_MAX;
    g->shares = 1024;
    g->mem_limit = CG_MEM_LIMIT_DEFAULT;
    g->mem_high = CG_MEM_LIMIT_DEFAULT;
    g->mem_soft = CG_MEM_LIMIT_DEFAULT;
    g->mem_limit_max = v2 ? 1 : 0;
    g->mem_high_max = v2 ? 1 : 0;
    g->mem_swappiness = 60;
    g->cpu_uclamp_max = 1024;
    g->cpu_cfs_period = 100000;
    g->cpu_cfs_quota = -1;
    g->cpu_rt_period = 1000000;
    g->cpu_rt_runtime = 950000;
    g->max_depth = UINT64_MAX;
    g->max_desc = UINT64_MAX;
    g->blkio_weight = 500;
    g->blkio_bfq_weight = 100;
    g->dev_behavior = id ? c->groups[parent].dev_behavior : 0;
    strcpy(g->event_control, "0");
    if (id) {
        unsigned pn = c->groups[parent].dev_nrules;
        unsigned n = pn <= CG_DEV_RULES ? pn : CG_DEV_RULES;
        memcpy(g->dev_rules, c->groups[parent].dev_rules, n * sizeof g->dev_rules[0]);
        g->dev_nrules = n;
    }
    size_t rl = strlen(rel);
    if (rl >= sizeof g->path)
        rl = sizeof g->path - 1;
    memcpy(g->path, rel, rl);
    g->path[rl] = 0;

    if (!id) {
        g->cpus = cg_cpu_all();
        g->mems = 1;
    } else if (c->tree_id == 2 || v2) {
        g->cpus = c->groups[parent].cpus;
        g->mems = c->groups[parent].mems;
        if (c->tree_id == 2 && c->groups[parent].clone)
            g->clone = 1;
    }

    const char *leaf = strrchr(rel, '/');
    leaf = leaf ? leaf + 1 : rel;
    if (c->kind == CG_CTRL_FREEZER) {
        if (!strcmp(leaf, "Frozen")) {
            g->freezer_state = CG_FREE_FROZEN;
            g->self_freeze = 1;
        } else if (!strcmp(leaf, "Thawed")) {
            g->freezer_state = CG_FREE_THAWED;
            g->freeze_explicit_thaw = 1;
        }
    }

    g->node[0] = (struct cg_node){0040000u | (mode & 0777u), cred.uid, cred.gid};
    for (int i = 0; i < CF_COUNT; ++i) {
        unsigned m = cg_fdefs[i].mode;
        // Only cgroup2 root exposes cpuset.cpus/mems read-only; v1 root is 0644
        // (CG_TREE_CPUSET == 2 is the v1 cpuset controller tree, not cgroup2).
        if (v2 && !id && (i == CF_CS_CPUS || i == CF_CS_MEMS))
            m = 0100444u;
        g->node[(unsigned)i + 1] = (struct cg_node){m, cred.uid, cred.gid};
    }
}

static int cg_parse_u64(const char *s, uint64_t *out) {
    if (!*s)
        return -EINVAL;
    uint64_t v = 0;
    const char *p = s;
    for (; *p && *p >= '0' && *p <= '9'; ++p) {
        unsigned digit = (unsigned)(*p - '0');
        if (v > (UINT64_MAX - digit) / 10)
            return -EINVAL;
        v = v * 10 + digit;
    }
    if (p == s)
        return -EINVAL;
    for (; *p; ++p)
        if (*p != ' ' && *p != '\n' && *p != '\r' && *p != '\t')
            return -EINVAL;
    *out = v;
    return 0;
}

// Starnix modules/cgroupfs/memory.rs, parse_memory_limit. Guest page counters
// are 4 KiB even when the host uses a different hardware page size.
static int cg_parse_mem_limit(const char *s, unsigned fid, uint64_t *out) {
    if (!*s) {
        *out = 0; // A non-empty write consisting of whitespace was trimmed.
        return 0;
    }
    if (!strcmp(s, "max") ||
        ((fid == CF_MEM_LIMIT || fid == CF_MEM_SOFT) && !strcmp(s, "-1"))) {
        *out = CG_MEM_LIMIT_DEFAULT;
        return 0;
    }
    unsigned base = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
    } else if (s[0] == '0' && s[1] >= '0' && s[1] <= '9')
        base = 8;
    const char *digits = s;
    uint64_t v = 0;
    for (; *s; ++s) {
        unsigned d;
        if (*s >= '0' && *s <= '9') d = (unsigned)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a') + 10;
        else if (*s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A') + 10;
        else break;
        if (d >= base)
            break;
        if (v > (UINT64_MAX - d) / base)
            return -EINVAL;
        v = v * base + d;
    }
    if (s == digits)
        return -EINVAL;
    if (*s) {
        static const char units[] = "kKmMgGtTpPeE";
        const char *unit = strchr(units, *s);
        if (!unit || s[1])
            return -EINVAL;
        unsigned shift = 10 * (1 + (unsigned)(unit - units) / 2);
        if (v > (UINT64_MAX >> shift))
            return -EINVAL;
        v <<= shift;
    }
    *out = v >= CG_MEM_LIMIT_DEFAULT ? CG_MEM_LIMIT_DEFAULT : v & ~4095ULL;
    return 0;
}

// Parse all ratios before publishing any of them in the shared task VMO.
static int cg_set_zswapd(struct cg_group *g, char *s) {
    unsigned char ratios[3];
    for (unsigned i = 0; i < 3; ++i) {
        char *end = s;
        while (*end && *end != ' ' && *end != '\t')
            ++end;
        if (*end)
            *end++ = 0;
        uint64_t v;
        if (cg_parse_u64(s, &v) || v > 100)
            return -EINVAL;
        ratios[i] = (unsigned char)v;
        s = end;
        while (*s == ' ' || *s == '\t')
            ++s;
    }
    if (*s)
        return -EINVAL;
    memcpy(g->mem_zswapd, ratios, sizeof ratios);
    return 0;
}

static int cg_parse_i64(const char *s, int64_t *out) {
    if (!*s)
        return -EINVAL;
    const char *p = s + (*s == '-' ? 1 : 0);
    if (!*p)
        return -EINVAL;
    for (; *p; ++p)
        if (*p < '0' || *p > '9')
            return -EINVAL;
    char *end = 0;
    long long v = strtoll(s, &end, 10);
    if (!end || *end)
        return -EINVAL;
    *out = (int64_t)v;
    return 0;
}

static char *cg_trim(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        ++s;
    size_t n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    return s;
}

static int cg_print_str(char *text, size_t size, const char *s) {
    int n = snprintf(text, size, "%s", s);
    return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
}

static int cg_print_u64(char *text, size_t size, uint64_t value) {
    int n = snprintf(text, size, "%llu\n", (unsigned long long)value);
    return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
}

static int cg_print_i64(char *text, size_t size, int64_t value) {
    int n = snprintf(text, size, "%lld\n", (long long)value);
    return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
}

static int cg_fmt(char *text, size_t size, size_t *used, const char *fmt, ...) {
    if (*used >= size)
        return -EOVERFLOW;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(text + *used, size - *used, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= size - *used)
        return -EOVERFLOW;
    *used += (size_t)n;
    return 0;
}

static unsigned cg_group_cpus(const struct cg_tree *c, unsigned group, int effective) {
    unsigned limit = *c->used < c->capacity ? *c->used : c->capacity;
    unsigned cur = group;
    for (unsigned depth = 0; depth < CG_GROUP_MAX && cur < limit; ++depth) {
        unsigned bits = c->groups[cur].cpus;
        if (bits || !effective || !cur)
            return bits;
        unsigned p = c->groups[cur].parent;
        if (p == cur)
            break;
        cur = p;
    }
    return 0;
}

static unsigned cg_group_mems(const struct cg_tree *c, unsigned group, int effective) {
    unsigned limit = *c->used < c->capacity ? *c->used : c->capacity;
    unsigned cur = group;
    for (unsigned depth = 0; depth < CG_GROUP_MAX && cur < limit; ++depth) {
        unsigned bits = c->groups[cur].mems;
        if (bits || !effective || !cur)
            return bits ? bits : (effective ? 1 : 0);
        unsigned p = c->groups[cur].parent;
        if (p == cur)
            break;
        cur = p;
    }
    return effective ? 1 : 0;
}

static uint64_t cg_mem_resident(struct cg_tree *c, unsigned group) {
    uint64_t bytes = 0;
    cg_count(c, group, 1, 0, 0, &bytes);
    if (bytes > c->groups[group].mem_max_usage)
        c->groups[group].mem_max_usage = bytes;
    return bytes;
}

static uint64_t cg_mem_hierarchical_limit(const struct cg_tree *c, unsigned group) {
    uint64_t limit = CG_MEM_LIMIT_DEFAULT;
    for (unsigned d = 0; group < c->capacity && d <= CG_DEPTH_MAX; ++d) {
        const struct cg_group *g = &c->groups[group];
        if (g->mem_limit < limit)
            limit = g->mem_limit;
        if (!group)
            break;
        group = g->parent;
    }
    return limit;
}

static int cg_is_descendant(const struct cg_tree *c, unsigned group, unsigned ancestor) {
    unsigned limit = *c->used < c->capacity ? *c->used : c->capacity;
    for (unsigned d = 0; group && d < CG_GROUP_MAX; ++d) {
        if (group == ancestor)
            return 1;
        if (group >= limit)
            return 0;
        group = c->groups[group].parent;
    }
    return group == ancestor;
}

static int cg_count_subtree_groups(const struct cg_tree *c, unsigned group) {
    unsigned count = 0, limit = *c->used < c->capacity ? *c->used : c->capacity;
    for (unsigned i = 1; i < limit; ++i)
        if (c->groups[i].serial && cg_is_descendant(c, i, group))
            ++count;
    return count;
}

static int cg_self_freeze_effective(const struct cg_tree *c, unsigned group) {
    unsigned limit = *c->used < c->capacity ? *c->used : c->capacity;
    for (unsigned d = 0; d < CG_GROUP_MAX && group < limit; ++d) {
        if (c->groups[group].self_freeze)
            return 1;
        if (!group)
            break;
        group = c->groups[group].parent;
    }
    return 0;
}

static int cg_format_controllers(unsigned mask, char *text, size_t size) {
    static const struct { unsigned bit; const char *name; } names[] = {
        {FB_CPUSET, "cpuset"}, {FB_CPU, "cpu"}, {FB_MEMORY, "memory"},
        {FB_PIDS, "pids"}, {FB_BLKIO, "io"},
    };
    size_t used = 0;
    for (unsigned i = 0; i < sizeof names / sizeof *names; ++i) {
        if (!(mask & names[i].bit))
            continue;
        int n = snprintf(text + used, size - used, "%s%s", used ? " " : "", names[i].name);
        if (n < 0 || (size_t)n >= size - used)
            return -EOVERFLOW;
        used += (size_t)n;
    }
    if (!used)
        return 0;
    if (used + 2 > size)
        return -EOVERFLOW;
    text[used++] = '\n';
    text[used] = 0;
    return (int)used;
}

static int cg_v2_subtree_write(struct cg_group *g, char *buf) {
    unsigned enable = 0, disable = 0;
    char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p)
            break;
        char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
        char saved = *p;
        *p = 0;
        unsigned bit = 0;
        char prefix = start[0];
        const char *name = start + 1;
        int ok = prefix == '+' || prefix == '-';
        if (ok) {
            if (!strcmp(name, "cpuset")) bit = FB_CPUSET;
            else if (!strcmp(name, "cpu")) bit = FB_CPU;
            else if (!strcmp(name, "memory")) bit = FB_MEMORY;
            else if (!strcmp(name, "pids")) bit = FB_PIDS;
            else if (!strcmp(name, "io")) bit = FB_BLKIO;
            else if (!strcmp(name, "freezer")) bit = FB_FREEZER;
            else ok = 0;
        }
        *p = saved;
        if (!ok)
            return -EINVAL;
        if (prefix == '+') {
            enable |= bit;
            disable &= ~bit;
        } else {
            disable |= bit;
            enable &= ~bit;
        }
        if (!saved)
            break;
    }
    g->subtree_control = (g->subtree_control | enable) & ~disable;
    return 0;
}

static int cg_dev_major_parse(const char **pp, unsigned *out) {
    const char *p = *pp;
    if (*p == '*') {
        *out = UINT32_MAX;
        *pp = p + 1;
        return 0;
    }
    if (*p < '0' || *p > '9')
        return -EINVAL;
    char *end;
    unsigned long v = strtoul(p, &end, 10);
    if (end == p || v > UINT32_MAX)
        return -EINVAL;
    *out = (unsigned)v;
    *pp = end;
    return 0;
}

static int cg_dev_rule_parse(const char *b, struct cg_dev_rule *ex) {
    memset(ex, 0, sizeof *ex);
    if (*b == 'a') ex->type = DEV_TYPE_ALL;
    else if (*b == 'b') ex->type = DEV_TYPE_BLOCK;
    else if (*b == 'c') ex->type = DEV_TYPE_CHAR;
    else return -EINVAL;
    ++b;
    if (*b != ' ' && *b != '\t')
        return -EINVAL;
    while (*b == ' ' || *b == '\t') ++b;
    if (cg_dev_major_parse(&b, &ex->major) || *b != ':')
        return -EINVAL;
    ++b;
    if (cg_dev_major_parse(&b, &ex->minor) || (*b != ' ' && *b != '\t'))
        return -EINVAL;
    while (*b == ' ' || *b == '\t') ++b;
    unsigned acc = 0, n = 0;
    for (; *b; ++b, ++n) {
        if (n >= 3)
            return -EINVAL;
        if (*b == 'r') acc |= CG_DEV_ACC_READ;
        else if (*b == 'w') acc |= CG_DEV_ACC_WRITE;
        else if (*b == 'm') acc |= CG_DEV_ACC_MKNOD;
        else return -EINVAL;
    }
    if (!acc)
        return -EINVAL;
    ex->access = acc;
    return 0;
}

static void cg_dev_rule_add(struct cg_group *g, const struct cg_dev_rule *ex) {
    for (unsigned i = 0; i < g->dev_nrules; ++i) {
        struct cg_dev_rule *r = &g->dev_rules[i];
        if (r->type == ex->type && r->major == ex->major && r->minor == ex->minor) {
            r->access |= ex->access;
            return;
        }
    }
    if (g->dev_nrules < CG_DEV_RULES)
        g->dev_rules[g->dev_nrules++] = *ex;
}

static void cg_dev_rule_rm(struct cg_group *g, const struct cg_dev_rule *ex) {
    for (unsigned i = 0; i < g->dev_nrules; ++i) {
        struct cg_dev_rule *r = &g->dev_rules[i];
        if (r->type != ex->type || r->major != ex->major || r->minor != ex->minor)
            continue;
        r->access &= ~ex->access;
        if (!r->access)
            g->dev_rules[i] = g->dev_rules[--g->dev_nrules];
        return;
    }
}

static int cg_has_children(const struct cg_tree *c, unsigned group) {
    unsigned limit = *c->used < c->capacity ? *c->used : c->capacity;
    for (unsigned i = 1; i < limit; ++i)
        if (c->groups[i].serial && c->groups[i].parent == group)
            return 1;
    return 0;
}

static int cg_dev_rule_match(const struct cg_dev_rule *r, unsigned tbit, unsigned major,
                             unsigned minor) {
    if (!(r->type & tbit))
        return 0;
    if (r->major != UINT32_MAX && r->major != major)
        return 0;
    if (r->minor != UINT32_MAX && r->minor != minor)
        return 0;
    return 1;
}

static int cg_devices_group_allowed(const struct cg_group *g, unsigned tbit, unsigned major,
                                    unsigned minor, unsigned access_mask) {
    unsigned bits = 0;
    for (unsigned i = 0; i < g->dev_nrules && i < CG_DEV_RULES; ++i)
        if (cg_dev_rule_match(&g->dev_rules[i], tbit, major, minor))
            bits |= g->dev_rules[i].access;
    if (g->dev_behavior == 0)
        return (bits & access_mask) ? -EPERM : 0;
    return (access_mask & ~bits) ? -EPERM : 0;
}

static int cg_devices_write(struct cg_tree *c, unsigned group, int is_allow, char *buf) {
    if (cred.uid && !(cred.effective & (1UL << 21)))
        return -EPERM;
    struct cg_group *g = c->groups + group;
    if (!strcmp(buf, "a")) {
        if (cg_has_children(c, group))
            return -EINVAL;
        g->dev_nrules = 0;
        g->dev_behavior = is_allow ? 0 : 1;
        if (is_allow && group) {
            struct cg_group *p = c->groups + g->parent;
            unsigned n = p->dev_nrules <= CG_DEV_RULES ? p->dev_nrules : CG_DEV_RULES;
            memcpy(g->dev_rules, p->dev_rules, n * sizeof g->dev_rules[0]);
            g->dev_nrules = n;
            g->dev_behavior = p->dev_behavior;
        }
        return 0;
    }
    struct cg_dev_rule ex;
    if (*buf == '*' && buf[1] == ':') {
        char with_type[80];
        int n = snprintf(with_type, sizeof with_type, "a %s", buf);
        if (n < 0 || (size_t)n >= sizeof with_type)
            return -EINVAL;
        if (cg_dev_rule_parse(with_type, &ex))
            return -EINVAL;
    } else if (cg_dev_rule_parse(buf, &ex))
        return -EINVAL;

    if (is_allow) {
        if (g->dev_behavior == 0) {
            cg_dev_rule_rm(g, &ex);
            return 0;
        }
        if (group) {
            struct cg_group *p = c->groups + g->parent;
            unsigned types[2] = {DEV_TYPE_BLOCK, DEV_TYPE_CHAR};
            for (unsigned i = 0; i < 2; ++i)
                if ((ex.type & types[i]) &&
                    cg_devices_group_allowed(p, types[i], ex.major, ex.minor, ex.access))
                    return -EPERM;
        }
        cg_dev_rule_add(g, &ex);
        return 0;
    }
    if (g->dev_behavior == 1) {
        cg_dev_rule_rm(g, &ex);
        return 0;
    }
    cg_dev_rule_add(g, &ex);
    return 0;
}

int cg_devices_check(const char *path_or_group, char type, unsigned major, unsigned minor,
                     unsigned access_mask) {
    if (!tasks || !access_mask)
        return 0;
    unsigned tbit = type == 'b' || type == 1 ? DEV_TYPE_BLOCK :
                    type == 'c' || type == 2 ? DEV_TYPE_CHAR : DEV_TYPE_ALL;
    struct cg_tree dt = cg_tree_view(CG_TREE_DEVICES);
    if (!*dt.mounted)
        return 0;
    unsigned group = 0, found = 0;
    if (path_or_group) {
        struct cg_req req = {.action = CG_LOOKUP, .access = 0};
        if (!guest_cgroup(path_or_group, &req) && req.tree == CG_TREE_DEVICES) {
            group = req.group;
            found = 1;
        }
        if (!found) {
            unsigned limit = *dt.used < dt.capacity ? *dt.used : dt.capacity;
            for (unsigned i = 0; i < limit; ++i) {
                if (dt.groups[i].serial && !strcmp(dt.groups[i].path, path_or_group)) {
                    group = i;
                    found = 1;
                    break;
                }
            }
        }
    }
    if (!found && path_or_group && strcmp(path_or_group, "/"))
        return -ENOENT;
    int rc = cg_enter();
    if (rc)
        return rc;
    rc = 0;
    unsigned limit = *dt.used < dt.capacity ? *dt.used : dt.capacity;
    for (unsigned gid = group, depth = 0; depth < CG_GROUP_MAX; ++depth) {
        if (gid >= limit || (!dt.groups[gid].serial && gid)) {
            rc = -ENOENT;
            break;
        }
        int ok = cg_devices_group_allowed(&dt.groups[gid], tbit, major, minor, access_mask);
        if (ok) {
            rc = ok;
            break;
        }
        if (!gid)
            break;
        gid = dt.groups[gid].parent;
    }
    cg_leave();
    return rc;
}

static int cg_file_read(struct cg_tree *c, struct cg_mount_rec *m, unsigned group, int fid,
                        char *text, size_t size) {
    struct cg_group *g = c->groups + group;
    if (!size)
        return -EOVERFLOW;
    switch (fid) {
    case CF_PROCS:
    case CF_TASKS:
    case CF_V2_THREADS:
        return cg_count(c, group, 0, text, size, 0);
    case CF_CLONE:
        return cg_print_u64(text, size, g->clone);
    case CF_NOTIFY:
        return cg_print_u64(text, size, g->notify_on_release);
    case CF_SANE:
        return cg_print_str(text, size, "0\n");
    case CF_MEM_MAX:
        if (m->v2 && g->mem_limit_max)
            return cg_print_str(text, size, "max\n");
        return cg_print_u64(text, size, g->mem_limit);
    case CF_MEM_LIMIT:
        return cg_print_u64(text, size, g->mem_limit);
    case CF_MEM_HIGH:
        if (g->mem_high_max)
            return cg_print_str(text, size, "max\n");
        return cg_print_u64(text, size, g->mem_high);
    case CF_MEM_LOW:
        if (m->v2 && g->mem_low == CG_MEM_LIMIT_DEFAULT)
            return cg_print_str(text, size, "max\n");
        return cg_print_u64(text, size, g->mem_low);
    case CF_MEM_MIN:
        if (m->v2 && g->mem_min == CG_MEM_LIMIT_DEFAULT)
            return cg_print_str(text, size, "max\n");
        return cg_print_u64(text, size, g->mem_min);
    case CF_MEM_NAME: {
        int n = snprintf(text, size, "%s\n", g->mem_name);
        return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
    }
    case CF_MEM_SCORE:
        return cg_print_u64(text, size, g->mem_app_score);
    case CF_MEM_ANON_WMARK:
        return cg_print_u64(text, size, g->mem_anon_wmark);
    case CF_MEM_ZSWAPD: {
        int n = snprintf(text, size, "%u %u %u\n", (unsigned)g->mem_zswapd[0],
                         (unsigned)g->mem_zswapd[1], (unsigned)g->mem_zswapd[2]);
        return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
    }
    case CF_MEM_CURRENT:
    case CF_MEM_USAGE:
        return cg_print_u64(text, size, cg_mem_resident(c, group));
    case CF_MEM_SOFT:
        return cg_print_u64(text, size, g->mem_soft);
    case CF_MEM_FAILCNT:
        return cg_print_u64(text, size, g->mem_failcnt);
    case CF_MEM_MAX_USAGE:
        (void)cg_mem_resident(c, group);
        return cg_print_u64(text, size, g->mem_max_usage);
    case CF_MEM_STAT: {
        uint64_t bytes = cg_mem_resident(c, group);
        size_t used = 0;
        int rc = cg_fmt(text, size, &used,
                        "anon %llu\nfile 0\nkernel 0\nsock 0\nshmem 0\nfile_mapped 0\n"
                        "file_dirty 0\nfile_writeback 0\nanon_thp 0\ninactive_anon %llu\n"
                        "active_anon 0\ninactive_file 0\nactive_file 0\nunevictable 0\n"
                        "slab_reclaimable 0\nslab_unreclaimable 0\nslab 0\n"
                        "cache 0\nrss %llu\nrss_huge 0\nswap 0\nhierarchical_memory_limit %llu\n"
                        "usage %llu\n",
                        (unsigned long long)bytes, (unsigned long long)bytes,
                        (unsigned long long)bytes,
                        (unsigned long long)cg_mem_hierarchical_limit(c, group),
                        (unsigned long long)bytes);
        return rc ? rc : (int)used;
    }
    case CF_MEM_OOM: {
        unsigned under = 0;
#ifdef FL_CORE_IMAGES
        extern int guest_pressure_current_level(void);
        under = guest_pressure_current_level() == MC_OOM_EVENT ? 1 : 0;
#endif
        int n = snprintf(text, size, "oom_kill_disable %u\nunder_oom %u\n",
                         g->mem_oom_disable, under);
        return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
    }
    case CF_MEM_PLEVEL:
        return cg_print_str(text, size, g->pressure_level == 3 ? "critical\n" :
                            g->pressure_level == 2 ? "medium\n" : "low\n");
    case CF_MEM_PRESSURE: {
        struct psi_snapshot snap;
        psi_stats_snapshot(&g->psi, &snap);
        return psi_format(text, size, &snap);
    }
    case CF_MEM_EVENTS:
    case CF_MEM_EVENTS_LOCAL: {
        size_t used = 0;
        int rc = cg_fmt(text, size, &used,
                        "low %llu\nhigh %llu\nmax %llu\noom %llu\noom_kill %llu\noom_group_kill 0\n",
                        (unsigned long long)g->mem_ev_low, (unsigned long long)g->mem_ev_high,
                        (unsigned long long)g->mem_ev_max, (unsigned long long)g->mem_ev_oom,
                        (unsigned long long)g->mem_ev_oom_kill);
        return rc ? rc : (int)used;
    }
    case CF_MEM_SWAPPINESS:
        return cg_print_u64(text, size, g->mem_swappiness);
    case CF_MEM_MOVE_CHARGE:
        return cg_print_u64(text, size, g->mem_move_charge);
    case CF_EVENT_CONTROL: {
        int n = snprintf(text, size, "%s\n", g->event_control);
        return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
    }
    case CF_PIDS_MAX:
        if (g->max == UINT32_MAX)
            return cg_print_str(text, size, "max\n");
        return cg_print_u64(text, size, g->max);
    case CF_PIDS_PEAK:
        return cg_print_u64(text, size, g->peak);
    case CF_PIDS_CURRENT: {
        int n = cg_count(c, group, 1, 0, 0, 0);
        return n < 0 ? n : cg_print_u64(text, size, (uint64_t)n);
    }
    case CF_PIDS_EVENTS: {
        int n = snprintf(text, size, "max %llu\n", (unsigned long long)g->events);
        return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
    }
    case CF_PIDS_DENIED:
        return cg_print_u64(text, size, g->denied);

    case CF_CPU_SHARES:
        return cg_print_u64(text, size, g->shares);
    case CF_CPU_BOOST:
        return cg_print_i64(text, size, g->cpu_boost);
    case CF_CPU_VIP:
        return cg_print_i64(text, size, g->cpu_vip_prio);
    case CF_CPU_UCLAT:
        return cg_print_i64(text, size, g->cpu_uclamp_lat);
    case CF_CPU_UCMIN:
        return cg_print_i64(text, size, g->cpu_uclamp_min);
    case CF_CPU_UCMAX:
        return cg_print_i64(text, size, g->cpu_uclamp_max);
    case CF_CPU_TS_EXEMPT:
        return cg_print_i64(text, size, g->cpu_ts_exempt);
    case CF_CPU_TS_MAXD:
        return cg_print_i64(text, size, g->cpu_ts_max_delay);
    case CF_CPU_TS_PCT:
        return cg_print_i64(text, size, g->cpu_ts_pct);
    case CF_CPU_CFS_PERIOD:
        return cg_print_i64(text, size, g->cpu_cfs_period);
    case CF_CPU_CFS_QUOTA:
        return cg_print_i64(text, size, g->cpu_cfs_quota);
    case CF_CPU_RT_PERIOD:
        return cg_print_i64(text, size, g->cpu_rt_period);
    case CF_CPU_RT_RUNTIME:
        return cg_print_i64(text, size, g->cpu_rt_runtime);
    case CF_CPU_RT_DOWN:
        return cg_print_i64(text, size, g->cpu_rt_downgrade);
    case CF_CPU_RT_NICE:
        return cg_print_i64(text, size, g->cpu_rt_downgrade_nice);
    case CF_CPU_STAT:
        return cg_print_str(text, size, "nr_periods 0\nnr_throttled 0\nthrottled_time 0\n");
    case CF_CPU_MAX:
        if (g->cpu_cfs_quota < 0) {
            int n = snprintf(text, size, "max %lld\n", (long long)g->cpu_cfs_period);
            return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
        } else {
            int n = snprintf(text, size, "%lld %lld\n", (long long)g->cpu_cfs_quota,
                             (long long)g->cpu_cfs_period);
            return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
        }
    case CF_CS_CPUS:
        return cg_print_list(g->cpus, text, size);
    case CF_CS_MEMS:
        return cg_print_list(g->mems, text, size);
    case CF_CS_EFF_CPUS:
        return cg_print_list(cg_group_cpus(c, group, 1), text, size);
    case CF_CS_EFF_MEMS:
        return cg_print_list(cg_group_mems(c, group, 1), text, size);

    case CF_FRZ_STATE:
        return cg_print_str(text, size, g->freezer_state == CG_FREE_FROZEN ? "FROZEN\n" :
                            g->freezer_state == CG_FREE_FREEZING ? "FREEZING\n" : "THAWED\n");
    case CF_FRZ_SELF:
        return cg_print_u64(text, size, (g->freezer_state != CG_FREE_THAWED || g->self_freeze) ? 1 : 0);
    case CF_FRZ_PARENT: {
        unsigned p = g->parent, lim = *c->used < c->capacity ? *c->used : c->capacity;
        for (unsigned d = 0; d < CG_GROUP_MAX && p < lim; ++d) {
            if (c->groups[p].freezer_state != CG_FREE_THAWED)
                return cg_print_str(text, size, "1\n");
            if (!p)
                break;
            p = c->groups[p].parent;
        }
        return cg_print_str(text, size, "0\n");
    }
    case CF_WS_STATE:
        return cg_print_u64(text, size, g->ws_state);
    case CF_WS_DATA:
    case CF_WS_DFXINFO: {
        size_t used = 0;
        int rc = cg_fmt(text, size, &used,
                        "monitor_state %llu\nworkingset_refault %llu\nworkingset_activate %llu\n"
                        "workingset_young %llu\nrecords_cleared %llu\ndfx %llu\n",
                        (unsigned long long)g->ws_state, (unsigned long long)g->ws_refault,
                        (unsigned long long)g->ws_activate, (unsigned long long)g->ws_young,
                        (unsigned long long)g->ws_clear_count, (unsigned long long)g->ws_dfx);
        return rc ? rc : (int)used;
    }
    case CF_WS_DFXERROR:
        return cg_print_u64(text, size, g->ws_error);
    case CF_BLK_WEIGHT:
        return cg_print_u64(text, size, g->blkio_weight);
    case CF_BLK_BFQ_WEIGHT:
        return cg_print_u64(text, size, g->blkio_bfq_weight);
    case CF_BLK_WEIGHT_DEV:
    case CF_BLK_RD_BPS:
    case CF_BLK_WR_BPS:
    case CF_BLK_RD_IOPS:
    case CF_BLK_WR_IOPS: {
        size_t used = 0;
        for (unsigned i = 0; i < g->blkio_nrules; ++i) {
            if (g->blkio_rules[i].kind != (unsigned)fid)
                continue;
            int rc = cg_fmt(text, size, &used, "%u:%u %llu\n", g->blkio_rules[i].major,
                            g->blkio_rules[i].minor,
                            (unsigned long long)g->blkio_rules[i].value);
            if (rc)
                return rc;
        }
        return (int)used;
    }
    case CF_BLK_STAT:
    case CF_BLK_IO_SBYTES: {
        size_t used = 0;
        int rc = cg_fmt(text, size, &used, "Total %llu\n", (unsigned long long)g->blkio_stat_bytes);
        return rc ? rc : (int)used;
    }
    case CF_DEV_LIST: {
        size_t used = 0;
        if (g->dev_behavior == 0)
            return cg_print_str(text, size, "a *:* rwm\n");
        for (unsigned i = 0; i < g->dev_nrules; ++i) {
            const struct cg_dev_rule *r = &g->dev_rules[i];
            char t = r->type == DEV_TYPE_ALL ? 'a' : r->type == DEV_TYPE_CHAR ? 'c' : 'b';
            char mj[16], mn[16], acc[4];
            int n = 0;
            if (r->major == UINT32_MAX) strcpy(mj, "*");
            else snprintf(mj, sizeof mj, "%u", r->major);
            if (r->minor == UINT32_MAX) strcpy(mn, "*");
            else snprintf(mn, sizeof mn, "%u", r->minor);
            if (r->access & CG_DEV_ACC_READ) acc[n++] = 'r';
            if (r->access & CG_DEV_ACC_WRITE) acc[n++] = 'w';
            if (r->access & CG_DEV_ACC_MKNOD) acc[n++] = 'm';
            acc[n] = 0;
            int rc = cg_fmt(text, size, &used, "%c %s:%s %s\n", t, mj, mn, acc);
            if (rc)
                return rc;
        }
        return (int)used;
    }
    case CF_STUNE_BOOST:
        return cg_print_i64(text, size, g->stune_boost);
    case CF_STUNE_PREFER:
        return cg_print_i64(text, size, g->stune_prefer_idle);
    case CF_V2_CONTROLLERS: {
        unsigned mask = m->kind_mask;
        if (group) {
            unsigned p = g->parent;
            mask = p < c->capacity ? (c->groups[p].subtree_control & m->kind_mask) : 0;
        } else
            mask &= FB_V2_CONTROLLERS;
        return cg_format_controllers(mask, text, size);
    }
    case CF_V2_SUBTREE:
        return cg_format_controllers(g->subtree_control, text, size);
    case CF_V2_TYPE:
        return cg_print_str(text, size, g->ctype == 1 ? "threaded\n" : "domain\n");
    case CF_V2_EVENTS: {
        int pop = cg_count(c, group, 1, 0, 0, 0);
        int frz = cg_self_freeze_effective(c, group);
        int n = snprintf(text, size, "populated %d\nfrozen %d\n", pop < 0 ? 0 : pop, frz);
        return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
    }
    case CF_V2_STAT: {
        int nd = cg_count_subtree_groups(c, group);
        int n = snprintf(text, size, "nr_descendants %d\nnr_dying_descendants 0\n", nd < 0 ? 0 : nd);
        return n < 0 || (size_t)n >= size ? -EOVERFLOW : n;
    }
    case CF_V2_MAX_DEPTH:
        if (g->max_depth == UINT64_MAX)
            return cg_print_str(text, size, "max\n");
        return cg_print_u64(text, size, g->max_depth);
    case CF_V2_MAX_DESC:
        if (g->max_desc == UINT64_MAX)
            return cg_print_str(text, size, "max\n");
        return cg_print_u64(text, size, g->max_desc);
    case CF_V2_FREEZE:
        return cg_print_str(text, size, g->self_freeze ? "1\n" : "0\n");
    case CF_IO_STAT:
        return cg_print_str(text, size, "rbytes=0 wbytes=0 rios=0 wios=0 dbytes=0 dios=0\n");
    default:
        return -EOPNOTSUPP;
    }
}

static int cg_set_scalar_field(struct cg_group *g, unsigned fid, char *buf) {
    if (fid == CF_CPU_CFS_QUOTA || fid == CF_CPU_RT_RUNTIME || fid == CF_CPU_VIP ||
        fid == CF_CPU_RT_NICE || fid == CF_CPU_TS_EXEMPT || fid == CF_CPU_TS_MAXD ||
        fid == CF_CPU_BOOST || fid == CF_CPU_UCLAT || fid == CF_CPU_UCMIN || fid == CF_CPU_UCMAX ||
        fid == CF_CPU_TS_PCT || fid == CF_CPU_CFS_PERIOD || fid == CF_CPU_RT_PERIOD ||
        fid == CF_CPU_RT_DOWN || fid == CF_STUNE_BOOST || fid == CF_STUNE_PREFER) {
        int64_t sv = 0;
        if ((fid == CF_CPU_UCMIN || fid == CF_CPU_UCMAX) && !strcmp(buf, "max")) sv = 1024;
        else if (cg_parse_i64(buf, &sv))
            return -EINVAL;
        int64_t min = 0, max = INT64_MAX;
        switch (fid) {
        // Signed scheduler boost is a percentage, distinct from the
        // boolean prefer_idle/uclamp controls. SoCPerf uses e.g. -99, 68.
        case CF_CPU_BOOST: case CF_STUNE_BOOST: min = -100; max = 100; break;
        case CF_CPU_UCLAT: case CF_CPU_RT_DOWN: case CF_STUNE_PREFER: max = 1; break;
        case CF_CPU_UCMIN: case CF_CPU_UCMAX: max = 1024; break;
        case CF_CPU_TS_PCT: max = 100; break;
        case CF_CPU_CFS_PERIOD: min = 1000; max = 1000000; break;
        case CF_CPU_CFS_QUOTA:
            if (sv != -1 && (sv < 1000 || sv > INT32_MAX)) return -EINVAL;
            min = -1; max = INT32_MAX; break;
        case CF_CPU_RT_PERIOD: min = 1; break;
        case CF_CPU_RT_RUNTIME: min = -1; break;
        case CF_CPU_VIP: case CF_CPU_RT_NICE: min = INT64_MIN; max = INT64_MAX; break;
        default: break;
        }
        if (sv < min || sv > max)
            return -EINVAL;
        switch (fid) {
        case CF_CPU_BOOST: g->cpu_boost = sv; break;
        case CF_CPU_VIP: g->cpu_vip_prio = sv; break;
        case CF_CPU_UCLAT: g->cpu_uclamp_lat = sv; break;
        case CF_CPU_UCMIN: g->cpu_uclamp_min = sv; break;
        case CF_CPU_UCMAX: g->cpu_uclamp_max = sv; break;
        case CF_CPU_TS_EXEMPT: g->cpu_ts_exempt = sv; break;
        case CF_CPU_TS_MAXD: g->cpu_ts_max_delay = sv; break;
        case CF_CPU_TS_PCT: g->cpu_ts_pct = sv; break;
        case CF_CPU_CFS_PERIOD: g->cpu_cfs_period = sv; break;
        case CF_CPU_CFS_QUOTA: g->cpu_cfs_quota = sv; break;
        case CF_CPU_RT_PERIOD: g->cpu_rt_period = sv; break;
        case CF_CPU_RT_RUNTIME: g->cpu_rt_runtime = sv; break;
        case CF_CPU_RT_DOWN: g->cpu_rt_downgrade = sv; break;
        case CF_CPU_RT_NICE: g->cpu_rt_downgrade_nice = sv; break;
        case CF_STUNE_BOOST: g->stune_boost = sv; break;
        case CF_STUNE_PREFER: g->stune_prefer_idle = sv; break;
        default: return -EINVAL;
        }
        return 0;
    }
    if (fid == CF_MEM_MAX || fid == CF_MEM_LIMIT || fid == CF_MEM_HIGH ||
        fid == CF_MEM_LOW || fid == CF_MEM_MIN || fid == CF_MEM_SOFT) {
        uint64_t bytes;
        if (cg_parse_mem_limit(buf, fid, &bytes))
            return -EINVAL;
        switch (fid) {
        case CF_MEM_MAX: case CF_MEM_LIMIT:
            g->mem_limit = bytes; g->mem_limit_max = bytes == CG_MEM_LIMIT_DEFAULT; break;
        case CF_MEM_HIGH:
            g->mem_high = bytes; g->mem_high_max = bytes == CG_MEM_LIMIT_DEFAULT; break;
        case CF_MEM_LOW: g->mem_low = bytes; break;
        case CF_MEM_MIN: g->mem_min = bytes; break;
        case CF_MEM_SOFT: g->mem_soft = bytes; break;
        }
        return 0;
    }
    if (!strcmp(buf, "max")) {
        switch (fid) {
        case CF_V2_MAX_DEPTH: g->max_depth = UINT64_MAX; return 0;
        case CF_V2_MAX_DESC: g->max_desc = UINT64_MAX; return 0;
        case CF_PIDS_MAX: g->max = UINT32_MAX; return 0;
        default: return -EINVAL;
        }
    }
    uint64_t v = 0;
    if (cg_parse_u64(buf, &v))
        return -EINVAL;
    switch (fid) {
    case CF_CLONE:
        if (v > 1) return -EINVAL;
        g->clone = (unsigned)v; return 0;
    case CF_NOTIFY:
        if (v > 1) return -EINVAL;
        g->notify_on_release = (unsigned)v; return 0;
    case CF_MEM_SCORE:
        if (v > 1000) return -EINVAL;
        g->mem_app_score = (unsigned)v; return 0;
    case CF_MEM_ANON_WMARK:
        if (v > UINT32_MAX) return -EINVAL;
        g->mem_anon_wmark = (unsigned)v; return 0;
    case CF_MEM_SWAPPINESS:
        if (v > 100) return -EINVAL;
        g->mem_swappiness = (unsigned)v; return 0;
    case CF_MEM_MOVE_CHARGE:
        if (v > INT32_MAX) return -EINVAL;
        g->mem_move_charge = (unsigned)v; return 0;
    case CF_MEM_OOM:
        if (v > 1) return -EINVAL;
        g->mem_oom_disable = (unsigned)v; return 0;
    case CF_PIDS_MAX:
        if (v > (1u << 22)) return -EINVAL;
        g->max = (unsigned)v; return 0;
    case CF_PIDS_DENIED:
        if (v > 1) return -EINVAL;
        g->denied = (unsigned)v; return 0;
    case CF_V2_MAX_DEPTH: g->max_depth = v; return 0;
    case CF_V2_MAX_DESC: g->max_desc = v; return 0;
    case CF_WS_STATE:
        if (v > 0xffff) return -EINVAL;
        g->ws_state = v; return 0;
    case CF_BLK_WEIGHT:
        if (v > 1000) return -EINVAL;
        g->blkio_weight = v; return 0;
    case CF_BLK_BFQ_WEIGHT:
        if (v > 10000) return -EINVAL;
        g->blkio_bfq_weight = v; return 0;
    default:
        return -EOPNOTSUPP;
    }
}

static void cg_for_each_member_group(struct cg_tree *c, unsigned group, int include_descendants,
                                     void (*fn)(unsigned id, unsigned old, unsigned next, void *arg),
                                     void *arg) {
    unsigned limit = (TASK_WORDS + 63) / 64;
    for (unsigned w = 0; w < limit; ++w)
        for (uint64_t gr = tasks->groups[w]; gr; gr &= gr - 1) {
            unsigned word = 64 * w + __builtin_ctzll(gr);
            for (uint64_t bits = tasks->bits[word]; bits; bits &= bits - 1) {
                unsigned id = word * 64 + __builtin_ctzll(bits);
                if (id >= FL_PID_LIMIT || !tasks->owner[id] || tasks->proc[id].zombie)
                    continue;
                unsigned mg = c->member[id];
                int match = include_descendants ? (mg < c->capacity && cg_is_descendant(c, mg, group)) :
                            (mg == group);
                if (match)
                    fn(id, 0, 0, arg);
            }
        }
}

static void cg_apply_share_cb(unsigned id, unsigned old, unsigned next, void *arg) {
    unsigned *args = arg; // args[0] = old, args[1] = next
    (void)old; (void)next;
    (void)cg_apply(id, 0, args[0], args[1]);
}

static void cg_apply_cpus_cb(unsigned id, unsigned old, unsigned next, void *arg) {
    unsigned *args = arg;
    (void)old; (void)next;
    (void)cg_apply(id, 1, args[0], args[1]);
}

static int cg_cpu_shares_write(struct cg_tree *c, unsigned group, char *buf) {
    int64_t v = 0;
    if (cg_parse_i64(buf, &v) || v < 2 || v > 262144)
        return -EINVAL;
    struct cg_group *g = c->groups + group;
    unsigned args[2] = {g->shares, (unsigned)v};
    g->shares = (unsigned)v;
    cg_for_each_member_group(c, group, 0, cg_apply_share_cb, args);
    return 0;
}

static int cg_cpuset_write(struct cg_tree *c, unsigned group, int cpus, char *buf) {
    // Root v1 cpuset.cpus/cpuset.mems is writable (mode 0644 gated by cg_access);
    // cgroup2 root exposes these files read-only via mode 0444.
    if (group >= c->capacity)
        return -EINVAL;
    struct cg_group *g = c->groups + group;
    unsigned parent = g->parent < c->capacity ? g->parent : 0;
    unsigned bound = cpus ? c->groups[parent].cpus : c->groups[parent].mems;
    if (!group) {
        // Bound root by online CPUs / node 0, not by its current (possibly
        // narrowed) mask, so a narrowed root can still be widened again.
        bound = cpus ? cg_cpu_all() : 1;
        if (!bound)
            bound = ~0u;
    } else if (!bound) {
        bound = cpus ? cg_cpu_all() : 1;
    }
    unsigned bits = 0;
    int rc = cg_parse_list(buf, bound, &bits);
    if (rc)
        return rc;
    if (!group && !bits)
        return -EINVAL;
    for (unsigned i = 1; i < *c->used && i < c->capacity; ++i) {
        struct cg_group *child = c->groups + i;
        unsigned cbits = cpus ? child->cpus : child->mems;
        if (child->serial && child->parent == group && (cbits & ~bits))
            return -EBUSY;
    }
    unsigned *value = cpus ? &g->cpus : &g->mems;
    unsigned args[2] = {*value, bits};
    *value = bits;
    if (cpus)
        cg_for_each_member_group(c, group, 0, cg_apply_cpus_cb, args);
    return 0;
}

static int cg_blkio_dev_write(struct cg_group *g, unsigned fid, char *buf) {
    char *p = buf;
    if (*p < '0' || *p > '9')
        return -EINVAL;
    char *end;
    unsigned long maj = strtoul(p, &end, 10);
    if (end == p || maj > UINT32_MAX || *end != ':')
        return -EINVAL;
    p = end + 1;
    if (*p < '0' || *p > '9')
        return -EINVAL;
    unsigned long min = strtoul(p, &end, 10);
    if (end == p || min > UINT32_MAX || (*end != ' ' && *end != '\t'))
        return -EINVAL;
    p = end;
    while (*p == ' ' || *p == '\t') ++p;
    uint64_t value = 0;
    if (cg_parse_u64(p, &value))
        return -EINVAL;
    for (unsigned i = 0; i < g->blkio_nrules; ++i) {
        struct cg_blkio_rule *r = &g->blkio_rules[i];
        if (r->kind == fid && r->major == (unsigned)maj && r->minor == (unsigned)min) {
            if (!value)
                g->blkio_rules[i] = g->blkio_rules[--g->blkio_nrules];
            else
                r->value = value;
            return 0;
        }
    }
    if (!value)
        return 0;
    if (g->blkio_nrules >= CG_BLKIO_RULES)
        return -ENOSPC;
    g->blkio_rules[g->blkio_nrules++] =
        (struct cg_blkio_rule){(unsigned)maj, (unsigned)min, fid, value};
    return 0;
}

static int cg_cpu_max_write(struct cg_group *g, char *buf) {
    char *end;
    long long quota;
    if (!strcmp(buf, "max")) {
        quota = -1;
        end = buf + 3;
        while (*end == ' ' || *end == '\t') ++end;
        if (!*end) {
            g->cpu_cfs_quota = -1;
            return 0;
        }
    } else {
        if (*buf != '-' && (*buf < '0' || *buf > '9'))
            return -EINVAL;
        quota = strtoll(buf, &end, 10);
        if (end == buf || (*end && *end != ' ' && *end != '\t') || (quota != -1 && quota < 1000) ||
            quota > INT32_MAX)
            return -EINVAL;
        while (*end == ' ' || *end == '\t') ++end;
        if (!*end) {
            g->cpu_cfs_quota = quota;
            return 0;
        }
    }
    uint64_t period = 0;
    if (cg_parse_u64(end, &period) || period < 1000 || period > 1000000)
        return -EINVAL;
    g->cpu_cfs_quota = quota;
    g->cpu_cfs_period = (int64_t)period;
    return 0;
}

static int cg_migrate_pid(struct cg_tree *c, struct cg_mount_rec *m, unsigned group, int is_tasks,
                          char *buf, int *freeze_dirty) {
    uint64_t value = 0;
    if (cg_parse_u64(buf, &value) || value >= FL_PID_LIMIT)
        return -ESRCH;
    unsigned id = value ? (unsigned)value : (unsigned)pid;
    if (!id || id >= FL_PID_LIMIT || !tasks->owner[id] || tasks->proc[id].zombie)
        return -ESRCH;
    if (is_tasks && (unsigned)tasks->owner[id] != 1)
        return -EOPNOTSUPP;
    if (cred.uid && cred.uid != task_real_uid(id))
        return -EACCES;
    if (c->tree_id == 2) {
        if (!c->groups[group].cpus || !c->groups[group].mems)
            return -ENOSPC;
        unsigned oldg = c->member[id] < c->capacity ? c->member[id] : 0;
        int rc = cg_apply(id, 1, c->groups[oldg].cpus, c->groups[group].cpus);
        if (rc && id == (unsigned)pid)
            return rc;
    } else if (c->tree_id == 3) {
        unsigned oldg = c->member[id] < c->capacity ? c->member[id] : 0;
        int rc = cg_apply(id, 0, c->groups[oldg].shares, c->groups[group].shares);
        if (rc && id == (unsigned)pid)
            return rc;
    }
    c->member[id] = group;
    // Linux pids_charge permits migrations above the configured limit.
    if (m->kind_mask & FB_PIDS)
        for (unsigned p = group; p; p = c->groups[p].parent) {
            unsigned n = cg_count(c, p, 1, NULL, 0, NULL);
            if (n > c->groups[p].peak)
                c->groups[p].peak = n;
        }
    if (m->tree == CG_TREE_FREEZER || m->tree == CG_TREE_V2 || (m->kind_mask & FB_FREEZER)) {
        cg_freeze_recalc_locked(id);
        *freeze_dirty = 1;
    }
    return 0;
}

static int cg_freezer_state_write(struct cg_tree *c, unsigned group, unsigned v2mode, char *buf) {
    unsigned next;
    if (v2mode) {
        uint64_t v = 0;
        if (cg_parse_u64(buf, &v) || v > 1)
            return -EINVAL;
        next = v ? CG_FREE_FROZEN : CG_FREE_THAWED;
    } else if (!strcmp(buf, "FROZEN") || !strcmp(buf, "FREEZING"))
        next = CG_FREE_FROZEN;
    else if (!strcmp(buf, "THAWED"))
        next = CG_FREE_THAWED;
    else
        return -EINVAL;

    struct cg_group *g = c->groups + group;
    g->freezer_state = next == CG_FREE_FROZEN ? CG_FREE_FREEZING : CG_FREE_THAWED;
    g->freeze_explicit_thaw = next == CG_FREE_THAWED;
    g->self_freeze = next == CG_FREE_FROZEN ? 1 : 0;
    unsigned lim = *c->used < c->capacity ? *c->used : c->capacity;
    for (unsigned id = 1; id < FL_PID_LIMIT; ++id) {
        if (!tasks->owner[id])
            continue;
        unsigned mg = c->member[id];
        if (mg < lim && cg_is_descendant(c, mg, group))
            cg_freeze_recalc_locked(id);
    }
    return 0;
}

static int cg_file_write(struct cg_tree *c, struct cg_mount_rec *m, unsigned group, int fid,
                         char *raw, int *freeze_dirty) {
    struct cg_group *g = c->groups + group;
    char *buf = cg_trim(raw);
    switch (fid) {
    case CF_PROCS:
        return cg_migrate_pid(c, m, group, 0, buf, freeze_dirty);
    case CF_TASKS:
        return cg_migrate_pid(c, m, group, 1, buf, freeze_dirty);
    case CF_CLONE: case CF_NOTIFY:
        return cg_set_scalar_field(g, (unsigned)fid, buf);
    case CF_MEM_NAME:
        if (!*buf || strlen(buf) >= sizeof g->mem_name || strchr(buf, '\n') || strchr(buf, '\r'))
            return -EINVAL;
        strcpy(g->mem_name, buf);
        return 0;
    case CF_MEM_ZSWAPD:
        return cg_set_zswapd(g, buf);
    case CF_MEM_PLEVEL:
        if (!strncmp(buf, "low", 3) && (!buf[3] || buf[3] == ',' || buf[3] == ' ' || buf[3] == '\t'))
            g->pressure_level = 1;
        else if (!strncmp(buf, "medium", 6) && (!buf[6] || buf[6] == ',' || buf[6] == ' ' || buf[6] == '\t'))
            g->pressure_level = 2;
        else if (!strncmp(buf, "critical", 8) && (!buf[8] || buf[8] == ',' || buf[8] == ' ' || buf[8] == '\t'))
            g->pressure_level = 3;
        else
            return -EINVAL;
        return 0;
    case CF_EVENT_CONTROL: {
        unsigned ev = 0, ctl = 0, level = 0;
        if (strlen(buf) >= sizeof g->event_control)
            return -EINVAL;
        if (mc_parse(buf, &ev, &ctl, &level))
            return -EINVAL;
        strcpy(g->event_control, buf);
        return 0;
    }
    case CF_CPU_SHARES:
        return cg_cpu_shares_write(c, group, buf);
    case CF_CPU_MAX:
        return cg_cpu_max_write(g, buf);
    case CF_CS_CPUS:
        return cg_cpuset_write(c, group, 1, buf);
    case CF_CS_MEMS:
        return cg_cpuset_write(c, group, 0, buf);
    case CF_FRZ_STATE:
        if (cg_freezer_state_write(c, group, 0, buf))
            return -EINVAL;
        *freeze_dirty = 1;
        return 0;
    case CF_V2_FREEZE:
        if (cg_freezer_state_write(c, group, 1, buf))
            return -EINVAL;
        *freeze_dirty = 1;
        return 0;
    case CF_WS_CLEARREC:
        g->ws_refault = 0;
        g->ws_activate = 0;
        ++g->ws_clear_count;
        return 0;
    case CF_WS_CLEARYOUNG:
        g->ws_young = 0;
        g->ws_activate = 0;
        return 0;
    case CF_BLK_WEIGHT_DEV: case CF_BLK_RD_BPS: case CF_BLK_WR_BPS:
    case CF_BLK_RD_IOPS: case CF_BLK_WR_IOPS:
        return cg_blkio_dev_write(g, (unsigned)fid, buf);
    case CF_BLK_RESET:
        g->blkio_stat_bytes = 0;
        return 0;
    case CF_DEV_ALLOW:
        return cg_devices_write(c, group, 1, buf);
    case CF_DEV_DENY:
        return cg_devices_write(c, group, 0, buf);
    case CF_V2_SUBTREE:
        return cg_v2_subtree_write(g, buf);
    case CF_V2_TYPE:
        if (!strcmp(buf, "domain")) { g->ctype = 0; return 0; }
        if (!strcmp(buf, "threaded")) { g->ctype = 1; return 0; }
        return -EINVAL;
    case CF_V2_THREADS:
        return cg_migrate_pid(c, m, group, 1, buf, freeze_dirty);
    case CF_SANE: case CF_PIDS_PEAK: case CF_PIDS_CURRENT: case CF_PIDS_EVENTS:
    case CF_MEM_CURRENT: case CF_MEM_USAGE: case CF_MEM_FAILCNT: case CF_MEM_MAX_USAGE:
    case CF_MEM_STAT: case CF_MEM_EVENTS: case CF_MEM_EVENTS_LOCAL:
    case CF_CPU_STAT: case CF_CS_EFF_CPUS: case CF_CS_EFF_MEMS:
    case CF_FRZ_SELF: case CF_FRZ_PARENT: case CF_WS_DATA: case CF_WS_DFXINFO:
    case CF_WS_DFXERROR: case CF_BLK_STAT: case CF_BLK_IO_SBYTES: case CF_DEV_LIST:
    case CF_V2_CONTROLLERS: case CF_V2_EVENTS: case CF_V2_STAT: case CF_IO_STAT:
        return -EACCES;
    case CF_MEM_PRESSURE:
        return -EOPNOTSUPP;
    default:
        return cg_set_scalar_field(g, (unsigned)fid, buf);
    }
}
