#ifdef FL_CORE_IMAGES
#include "volume.h"
#include "hub.h"
#include "memory-abi.h"
#endif
// Per-task state is intentionally outside the fork snapshot. New tasks start
// with no parent-death signal, while a plain exec preserves the caller's.
static unsigned char parent_death_signal[FL_THREAD_SLOTS];
static uint64_t prctl_timerslack[FL_THREAD_SLOTS];
static unsigned prctl_thp_disable[FL_THREAD_SLOTS];
static unsigned char prctl_subreaper[FL_THREAD_SLOTS];
static unsigned long prctl_ptracer[FL_THREAD_SLOTS];
static unsigned char prctl_io_flusher[FL_THREAD_SLOTS];
static __thread uintptr_t current_clear_tid;
static unsigned current_prctl_slot(void);
#include "jitfort.inc"
static unsigned char sched_policy[FL_THREAD_SLOTS];
static unsigned char sched_rt_prio[FL_THREAD_SLOTS];
static unsigned char sched_reset_fork[FL_THREAD_SLOTS];
static int sched_nice[FL_THREAD_SLOTS];
static uint32_t sched_util_min[FL_THREAD_SLOTS], sched_util_max[FL_THREAD_SLOTS];
static int sched_apply_profile(unsigned slot, int zprio);

static int sched_profile_zprio(unsigned pol, int rt_prio, int nice) {
    if (pol == 5)
        return 0;
    if (pol == 1 || pol == 2)
        return 27 + ((rt_prio - 1) * 4) / 98;
    int p = 6 + (nice + 20) / 2;
    return p < 6 ? 6 : p > 25 ? 25 : p;
}

struct sched_attr_abi {
    uint32_t size, policy;
    uint64_t flags;
    int32_t nice;
    uint32_t priority;
    uint64_t runtime, deadline, period;
    uint32_t umin, umax;
};
_Static_assert(sizeof(struct sched_attr_abi) == 56, "sched_attr ABI");

static long sched_set_one(unsigned slot, unsigned pol, unsigned reset,
                          int rt_prio, int nice) {
    if (pol > 5 || pol == 4)
        return -22;
    if (pol == 1 || pol == 2) {
        if (rt_prio < 1 || rt_prio > 99)
            return -22;
    } else {
        if (rt_prio != 0)
            return -22;
        if (nice < -20)
            nice = -20;
        if (nice > 19)
            nice = 19;
    }
    if (guest_sched_user_check(pol, reset, rt_prio, nice, sched_policy[slot],
                               sched_rt_prio[slot], sched_nice[slot],
                               sched_reset_fork[slot], limits[R_RTPRIO][0],
                               limits[R_NICE][0], cred.effective, 1))
        return -1;
    // An unchanged policy and parameters need no new Zircon profile.
    // Keep validation and the RT permission check above this fast path.
    if (pol == sched_policy[slot] && reset == sched_reset_fork[slot] &&
        rt_prio == sched_rt_prio[slot] &&
        ((pol != 0 && pol != 3) || nice == sched_nice[slot]))
        return 0;
    int rc = sched_apply_profile(slot, sched_profile_zprio(pol, rt_prio, nice));
    if (rc)
        return rc;
    sched_policy[slot] = pol;
    sched_rt_prio[slot] = (unsigned char)(pol == 1 || pol == 2 ? rt_prio : 0);
    sched_reset_fork[slot] = (unsigned char)!!reset;
    if (pol == 0 || pol == 3) {
        sched_nice[slot] = nice;
        if (slot == current_prctl_slot())
            cred.nice = nice;
    }
    return 0;
}

#include "klog-quota.inc"

static long identity(long nr, uint64_t *x) {
    switch (nr) {
    case FL_syslog:
        return klog_syscall_syslog(x);
    case FL_quotactl: {
        unsigned cmd = (uint32_t)x[0], type = cmd & KQ_SUBCMD_MASK;
        if (type >= 3)
            return -KQ_EINVAL;
        // klog_syscall_quotactl + kquota_serve_native handle NULL addr in Linux's
        // exact order (-ENODEV / -EPERM / -ESRCH / -ENOSYS before -EFAULT).
        return klog_syscall_quotactl(x);
    }
#ifdef FL_CORE_IMAGES
    case FL_uname: {
        struct fl_utsname name;
        int rc = hub_uname(&name);
        if (rc)
            return rc;
        if (__arch_copy_to_user((void *)x[0], &name, sizeof name))
            return -14;
        static int reported;
        if (!reported++) {
            char line[144];
            snprintf(line, sizeof line, "FL_UNAME pid=%d release=%s machine=%s\n",
                     pid, name.release, name.machine);
            zx_debug_write(line, strlen(line));
        }
        return 0;
    }
#endif
    case FL_getpgid:
    case FL_getsid: {
        int sid, group;
        int target = (int)x[0];
        int rc = fl_session_query(target ? target : pid, &sid, &group);
        if (rc)
            return rc;
        return nr == FL_getpgid ? group : sid;
    }
    case FL_setsid:
        if (pgid == pid)
            return -1;
        if (fl_session_update(pid, pid))
            return -22;
        return session_id = pgid = pid;
    case FL_setpgid: {
        if ((int)x[0] && (int)x[0] != pid)
            return -95;
        int group = (int)x[1] ? (int)x[1] : pid;
        if (group < 0)
            return -22;
        if (pid == session_id)
            return -1;
        if (group != pid && group != pgid)
            return -95;
        if (fl_session_update(session_id, group))
            return -22;
        pgid = group;
        return 0;
    }
    case FL_sysinfo: {
        struct {
            int64_t uptime;
            uint64_t loads[3], totalram, freeram, sharedram, bufferram, totalswap, freeswap;
            uint16_t procs, pad;
            uint32_t reserved;
            uint64_t totalhigh, freehigh;
            uint32_t unit;
        } info = {.uptime = zx_clock_get_monotonic() / 1000000000,
                  .totalram = zx_system_get_physmem(),
                  .procs = (uint16_t)task_total(cred.ruid, NULL),
                  .unit = 1};
        _Static_assert(sizeof info == 112, "sysinfo ABI");
#ifdef FL_CORE_IMAGES
        // Use the same launcher-owned aggregate snapshot as /proc/meminfo.
        char page[FL_PROC_PAGE];
        int got = hub_proc_read(FL_P_MEMINFO, 0, page);
        if (got > 0 && got <= (int)sizeof page) {
            info.freeram = guest_mem_bytes(page, got, "MemFree");
            info.bufferram = guest_mem_bytes(page, got, "Buffers");
            info.totalswap = guest_mem_bytes(page, got, "SwapTotal");
            info.freeswap = guest_mem_bytes(page, got, "SwapFree");
        }
#endif
        return __arch_copy_to_user((void *)x[0], &info, sizeof info) ? -14 : 0;
    }
    case FL_getcpu: {
        unsigned long allowed;
        long rc = zircon_linux_affinity(&allowed);
        if (rc)
            return rc;
        fl_cpu_resume();
        unsigned cpu = fl_virtual_cpu(64);
        if (cpu >= zx_system_get_num_cpus())
            return -5;
        if (x[0] && __arch_copy_to_user((void *)x[0], &cpu, sizeof cpu))
            return -14;
        // The runner exposes one guest NUMA node.
        unsigned node = 0;
        return x[1] && __arch_copy_to_user((void *)x[1], &node, sizeof node) ? -14 : 0;
    }
    case FL_sched_get_priority_max:
    case FL_sched_get_priority_min:
        // Linux 6.6 policy ranges. These are ABI limits, not a grant to
        // install real-time scheduler profiles on the Zircon host.
        switch ((int)x[0]) {
        case 1: // FIFO
        case 2: // RR
            return nr == FL_sched_get_priority_max ? 99 : 1;
        case 0: // OTHER
        case 3: // BATCH
        case 5: // IDLE
        case 6: // DEADLINE
            return 0;
        default:
            return -22;
        }
    case FL_sched_setscheduler:
    case FL_sched_setparam: {
        int target = (int)x[0];
        int set_policy = nr == FL_sched_setscheduler;
        uintptr_t arg = x[set_policy ? 2 : 1];
        int priority;
        if (target < 0 || !arg)
            return -22;
        if (__arch_copy_from_user(&priority, (void *)arg, sizeof priority))
            return -14;
        if (target && !live_tid(target))
            return -3;
        unsigned slot = target ? fl_thread_slot(target, pid) : current_prctl_slot();
        if (!slot || slot >= FL_THREAD_SLOTS)
            return -3;
        unsigned raw = set_policy ? (unsigned)x[1] : 0;
        unsigned pol = set_policy ? (raw & ~0x40000000u) : sched_policy[slot];
        unsigned reset = set_policy ? (raw & 0x40000000u ? 1 : 0) : sched_reset_fork[slot];
        return sched_set_one(slot, pol, reset, priority, sched_nice[slot]);
    }
    case FL_sched_getscheduler:
    case FL_sched_getparam: {
        int target = (int)x[0];
        if (target < 0)
            return -22;
        if (target && !live_tid(target))
            return -3;
        unsigned slot = target ? fl_thread_slot(target, pid) : current_prctl_slot();
        if (!slot || slot >= FL_THREAD_SLOTS)
            return -3;
        if (nr == FL_sched_getscheduler)
            return (long)(sched_policy[slot] | (sched_reset_fork[slot] ? 0x40000000u : 0));
        int priority = sched_rt_prio[slot];
        if (x[1] && __arch_copy_to_user((void *)x[1], &priority, sizeof priority))
            return -14;
        return x[1] ? 0 : -14;
    }
    case FL_sched_rr_get_interval: {
        int target = (int)x[0];
        if (target < 0)
            return -22;
        if (target && !live_tid(target))
            return -3;
        int64_t ts[2] = {0, 10000000};
        return __arch_copy_to_user((void *)x[1], ts, sizeof ts) ? -14 : 0;
    }
    case FL_sched_setattr: {
        int target = (int)x[0];
        if (target < 0 || x[2])
            return -22;
        if (!x[1])
            return -14;
        if (target && !live_tid(target))
            return -3;
        uint32_t size = 0;
        if (__arch_copy_from_user(&size, (void *)x[1], sizeof size))
            return -14;
        if (size < 48 || size > 512)
            return -22;
        struct sched_attr_abi a = {0};
        size_t copy = size < sizeof a ? size : sizeof a;
        if (__arch_copy_from_user(&a, (void *)x[1], copy))
            return -14;
        if (a.flags & ~0x7fULL)
            return -22;
        unsigned slot = target ? fl_thread_slot(target, pid) : current_prctl_slot();
        if (!slot || slot >= FL_THREAD_SLOTS)
            return -3;
        unsigned pol = (a.flags & 0x08ULL) ? sched_policy[slot] : a.policy;
        int rt_prio = (a.flags & 0x10ULL) ? sched_rt_prio[slot] : (int)a.priority;
        int nice = (a.flags & 0x10ULL) ? sched_nice[slot] : a.nice;
        int rc = sched_set_one(slot, pol, a.flags & 0x01ULL, rt_prio, nice);
        if (!rc) {
            if (a.flags & 0x20ULL)
                sched_util_min[slot] = a.umin > 1024 ? 1024 : a.umin;
            if (a.flags & 0x40ULL)
                sched_util_max[slot] = a.umax > 1024 ? 1024 : a.umax;
        }
        return rc;
    }
    case FL_sched_getattr: {
        int target = (int)x[0];
        if (target < 0 || x[3] || x[2] < 48 || x[2] > 512)
            return -22;
        if (target && !live_tid(target))
            return -3;
        unsigned slot = target ? fl_thread_slot(target, pid) : current_prctl_slot();
        if (!slot || slot >= FL_THREAD_SLOTS)
            return -3;
        uint64_t raw[64] = {0};
        struct sched_attr_abi a = {
            .size = (uint32_t)x[2],
            .policy = sched_policy[slot],
            .flags = sched_reset_fork[slot] ? 1ULL : 0ULL,
            .nice = sched_nice[slot],
            .priority = sched_rt_prio[slot],
            .umin = sched_util_min[slot],
            .umax = sched_util_max[slot],
        };
        memcpy(raw, &a, sizeof a);
        return __arch_copy_to_user((void *)x[1], raw, (size_t)x[2]) ? -14 : 0;
    }
    case FL_sched_setaffinity:
    case FL_sched_getaffinity: {
        int set = nr == FL_sched_setaffinity;
        unsigned len = (unsigned)x[1];
        int target = (int)x[0];
        unsigned long mask = 0;
        if (!set && (len < sizeof mask || len % sizeof mask))
            return -22;
        if (target < 0 || (target && !live_tid((unsigned)target)))
            return -3;
        unsigned slot = target ? fl_thread_slot((unsigned)target, pid) : current_prctl_slot();
        if (!slot || slot >= FL_THREAD_SLOTS)
            return -3;
        unsigned tid = slot == 1 ? (unsigned)pid : (unsigned)(FL_PID_LIMIT + slot - 2);
        unsigned long online = guest_online_cpu_mask(zx_system_get_num_cpus());
        if (set) {
            size_t copy = len < sizeof mask ? len : sizeof mask;
            if (copy && __arch_copy_from_user(&mask, (void *)x[2], copy))
                return -14;
            unsigned long effective = mask & online;
            if (!effective)
                return -22;
#ifdef FL_CORE_IMAGES
            long cg_rc = cg_setaffinity(target, mask);
            if (cg_rc == -22)
                return -22;
            if (cg_rc)
                fl_guest_affinity_seed(tid, effective);
#else
            fl_guest_affinity_seed(tid, effective);
#endif
            static unsigned samples;
            if (samples++ < 4)
                LOG("FL_CPU_SET pid=%d target=%d bytes=%u mask=%lx online=%lx\n",
                    pid, target, len, effective, online);
            return 0;
        }
        long rc = zircon_linux_task_affinity((int)tid, &mask, 0);
        if (rc || !mask)
            mask = online;
        mask &= online;
        return __arch_copy_to_user((void *)x[2], &mask, sizeof mask) ? -14 : (long)sizeof mask;
    }
    case FL_setrlimit:
    case FL_getrlimit:
    case FL_prlimit64: {
        unsigned res = nr == FL_prlimit64 ? x[1] : x[0];
        int target = nr == FL_prlimit64 ? (int)x[0] : 0;
        if (target && target != pid && !live_tid(target))
            return -3;
        if (res >= R_COUNT)
            return -22;
        init_task_limits();
        uint64_t *limit = limits[res];
        uintptr_t arg = nr == FL_prlimit64 ? x[2] : nr == FL_setrlimit ? x[1] : 0;
        uintptr_t old = nr == FL_prlimit64 ? x[3] : nr == FL_getrlimit ? x[1] : 0;
        if ((nr == FL_setrlimit && !arg) || (nr == FL_getrlimit && !old))
            return -14;
        uint64_t previous[2] = {limit[0], limit[1]};
        if (arg) {
            uint64_t next[2];
            if (__arch_copy_from_user(next, (void *)arg, sizeof next))
                return -14;
            if (next[0] > next[1])
                return -22;
            if (res == R_NOFILE && next[1] > FL_NOFILE_MAX)
                return -1;
            if (next[1] > limit[1] && !(cred.effective & (1UL << 24)))
                return -1;
            if (res == R_STACK && next[1] > STACK_LIMIT)
                return -95;
            // Acknowledge only changes actually enforced on this PAL.
            if (res != R_STACK && res != R_NPROC && res != R_NOFILE && res != R_MEMLOCK &&
                res != R_NICE && res != R_RTPRIO && memcmp(next, previous, sizeof next))
                return -95;
            memcpy(limit, next, sizeof next);
            if (res == R_MEMLOCK)
                fl_mlock_limit(&locked, limit[0]);
        }
        // Linux do_prlimit commits before copying out the old value, even on EFAULT.
        return old && __arch_copy_to_user((void *)old, previous, sizeof previous) ? -14 : 0;
    }
    case FL_setpriority: {
        unsigned which = (unsigned)x[0];
        int who = (int)x[1];
        if (which > 2)
            return -22;
        int n = (int)x[2];
        if (n < -20)
            n = -20;
        if (n > 19)
            n = 19;
        unsigned target_slot = 0;
        if (which == 0) {
            if (who < 0)
                return -3;
            target_slot = who ? fl_thread_slot((unsigned)who, pid) : current_prctl_slot();
            if (!target_slot || target_slot >= FL_THREAD_SLOTS)
                return -3;
            unsigned ttid = target_slot == 1 ? (unsigned)pid :
                            (unsigned)(FL_PID_LIMIT + target_slot - 2);
            if (!live_tid(ttid))
                return -3;
        }
        int applied = 0, failure = 0, matched = 0;
        for (unsigned s = 1; s < FL_THREAD_SLOTS; ++s) {
            unsigned stid = s == 1 ? (unsigned)pid : (unsigned)(FL_PID_LIMIT + s - 2);
            if (!live_tid(stid))
                continue;
            if (which == 0 && s != target_slot)
                continue;
            if (which == 1 && who && who != pgid)
                continue;
            if (which == 2 && who && (unsigned)who != cred.ruid)
                continue;
            matched = 1;
            int old = sched_nice[s];
            if (!guest_nice_can_lower(old, n, limits[R_NICE][0], cred.effective)) {
                failure = -13;
                continue;
            }
            int rc = sched_apply_profile(s, sched_profile_zprio(sched_policy[s],
                                                               sched_rt_prio[s], n));
            if (rc) {
                failure = rc;
                continue;
            }
            sched_nice[s] = n;
            ++applied;
        }
        if (!matched)
            return -3;
        if (which == 0 && target_slot == current_prctl_slot())
            cred.nice = n;
        return applied || !failure ? 0 : failure;
    }
    case FL_getpriority: {
        unsigned which = (unsigned)x[0], who = (unsigned)x[1];
        if (which > 2)
            return -22;
        int best = 20, found = 0;
        for (unsigned s = 1; s < FL_THREAD_SLOTS; ++s) {
            if (which == 0 && (who ? who != (unsigned)pid : s != current_prctl_slot()))
                continue;
            if (sched_nice[s] < best || !found) {
                best = sched_nice[s];
                found = 1;
            }
        }
        if (!found)
            return -3;
        return 20 - best;
    }
    case FL_umask: {
        unsigned previous = cred.creation_mask;
        cred.creation_mask = x[0] & 0777;
        static bool observed;
        if (!observed) {
            LOG("FL_UMASK pid=%d old=%o new=%o\n", pid, previous, cred.creation_mask);
            observed = true;
        }
        return previous;
    }
    case FL_getuid:
        return cred.ruid;
    case FL_geteuid:
        return cred.uid;
    case FL_getgid:
        return cred.rgid;
    case FL_getegid:
        return cred.gid;
    case FL_getresuid:
    case FL_getresgid:
        return guest_get_res_ids(nr == FL_getresuid, x);
    case FL_setuid:
    case FL_setgid:
    case FL_setreuid:
    case FL_setregid:
    case FL_setresuid:
    case FL_setresgid: {
        unsigned uid = cred.uid, gid = cred.gid, ruid = cred.ruid;
        pthread_mutex_lock(&signal_exit_lock);
        long rc = guest_set_ids(nr, x);
        pthread_mutex_unlock(&signal_exit_lock);
        if (!rc && ruid != cred.ruid)
            task_change_uid();
        if (!rc && (uid != cred.uid || gid != cred.gid))
            parent_death_signal[current_prctl_slot()] = 0;
        if (!rc && oom_slots) {
            oom_slots[pid].uid = cred.uid;
            oom_slots[pid].gid = cred.gid;
        }
        return rc;
    }
    case FL_setfsuid:
    case FL_setfsgid:
        // Linux setfsuid/setfsgid return the previous fsuid/fsgid without error.
        return nr == FL_setfsuid ? cred.uid : cred.gid;
    case FL_setgroups:
    case FL_getgroups:
        return guest_groups(nr, x);
    case FL_prctl:
        switch ((unsigned)x[0]) {
        case HM_PR_PRELINK: return prelink_control(x[1], x[2]);
        case 0x53564d41: // PR_SET_VMA, PR_SET_VMA_ANON_NAME
            return x[1] ? -22 : guest_vma_set_name(x[2], x[3], x[4]);
        case 0x53465055: return guest_actv_fpu(x);
        case 0x6a6974: // HM_PR_SET_JITFORT
            return jitfort_dispatch(&jitfort_space, &jitfort_pal, current_prctl_slot(), x[1], x[2]);
        case 0x70726f74: // musl HM_GOT_RO: RELRO already via mprotect; Linux returns EINVAL
            return -22;
        case 21: // PR_GET_SECCOMP
            return filter_mode();
        case 22: // PR_SET_SECCOMP
            if (x[1] == 1)
                return guest_seccomp(0, 0, 0);
            return x[1] == 2 ? guest_seccomp(1, 0, x[2]) : -22;
        case 1: // PR_SET_PDEATHSIG
            if (x[1] > 64)
                return -22;
            parent_death_signal[current_prctl_slot()] = x[1];
            return 0;
        case 2: { // PR_GET_PDEATHSIG
            int sig = parent_death_signal[current_prctl_slot()];
            return __arch_copy_to_user((void *)x[1], &sig, sizeof sig) ? -14 : 0;
        }
        case 3: // PR_GET_DUMPABLE
            return cred.dumpable;
        case 4: // PR_SET_DUMPABLE: never grant ptrace or Zircon handles
            if (x[1] > 1)
                return -22;
            cred.dumpable = x[1];
            return 0;
        case 23: // PR_CAPBSET_READ
            if (x[1] >= 41)
                return -22;
            return !!(cred.bounding & (1ULL << x[1]));
        case 24: // PR_CAPBSET_DROP
            if (!(cred.effective & (1ULL << 8)))
                return -1;
            if (x[1] >= 41)
                return -22;
            cred.bounding &= ~(1ULL << x[1]);
            return 0;
        case 38: // PR_SET_NO_NEW_PRIVS
            if (x[1] != 1 || x[2] || x[3] || x[4])
                return -22;
            filter_set_nnp();
            return 0;
        case 39: // PR_GET_NO_NEW_PRIVS
            if (x[1] || x[2] || x[3] || x[4])
                return -22;
            return filter_nnp();
        case 29: { // PR_SET_TIMERSLACK
            uint64_t slack = (int64_t)x[1] <= 0 ? 50000 : x[1];
            prctl_timerslack[current_prctl_slot()] = slack;
            return 0;
        }
        case 30: // PR_GET_TIMERSLACK
            return prctl_timerslack[current_prctl_slot()] ? (long)prctl_timerslack[current_prctl_slot()] : 50000;
        case 36: // PR_SET_CHILD_SUBREAPER
            prctl_subreaper[fl_thread_slot(pid, pid)] = !!x[1];
            return 0;
        case 37: { // PR_GET_CHILD_SUBREAPER
            int val = prctl_subreaper[fl_thread_slot(pid, pid)];
            return __arch_copy_to_user((void *)x[1], &val, sizeof val) ? -14 : 0;
        }
        case 40: { // PR_GET_TID_ADDRESS
            uintptr_t addr = current_clear_tid;
            return __arch_copy_to_user((void *)x[1], &addr, sizeof addr) ? -14 : 0;
        }
        case 41: { // PR_SET_THP_DISABLE
            if (x[3] || x[4] || (!x[1] && x[2]) || (x[2] & ~2UL))
                return -22;
            prctl_thp_disable[fl_thread_slot(pid, pid)] = x[1] ? (x[2] & 2UL ? 3 : 1) : 0;
            return 0;
        }
        case 42: // PR_GET_THP_DISABLE
            if (x[1] || x[2] || x[3] || x[4])
                return -22;
            return prctl_thp_disable[fl_thread_slot(pid, pid)];
        case 43: // PR_MPX_ENABLE_MANAGEMENT (reserved, not implemented by Linux)
        case 44: // PR_MPX_DISABLE_MANAGEMENT
            return -22;
        case 57: // PR_SET_IO_FLUSHER
            if (!(cred.effective & (1ULL << 24)))
                return -1;
            if (x[2] || x[3] || x[4] || (x[1] != 0 && x[1] != 1))
                return -22;
            prctl_io_flusher[current_prctl_slot()] = x[1];
            return 0;
        case 58: // PR_GET_IO_FLUSHER
            if (!(cred.effective & (1ULL << 24)))
                return -1;
            if (x[1] || x[2] || x[3] || x[4])
                return -22;
            return prctl_io_flusher[current_prctl_slot()];
        case 0x59616d61: { // PR_SET_PTRACER (Yama LSM)
            unsigned long tracer = x[1];
            unsigned leader = fl_thread_slot(pid, pid);
            if (!tracer) {
                prctl_ptracer[leader] = 0;
                return 0;
            }
            if (tracer == (unsigned long)-1 || (int)tracer == -1) {
                prctl_ptracer[leader] = (unsigned long)-1;
                return 0;
            }
            if (tracer > UINT32_MAX || !live_tid((unsigned)tracer))
                return -22;
            prctl_ptracer[leader] = tracer;
            return 0;
        }
        case 47: { // PR_CAP_AMBIENT (guest credentials only)
            if (x[3] || x[4])
                return -22;
            if (x[1] == 4 && !x[2]) {
                cred.ambient = 0;
                return 0;
            }
            if (x[2] >= 41)
                return -22;
            uint64_t bit = 1UL << x[2];
            if (x[1] == 1)
                return !!(cred.ambient & bit);
            if (x[1] == 3) {
                cred.ambient &= ~bit;
                return 0;
            }
            if (x[1] != 2)
                return -22;
            if ((cred.bits & 64) || !(cred.allowed & cred.inheritable & bit))
                return -1;
            cred.ambient |= bit;
            return 0;
        }
        case 7:
        case 8:
        case 27:
        case 28:
            return guest_securebits(x[0], x[1]);
        case 15: {
            char name[16];
            long err = strncpy_from_user_nofault(name, (const void *)x[1], sizeof name);
            if (err && err != -36)
                return err;
            name[15] = 0;
            liblinux_pal_thread_handle_t self = {.handle = zx_thread_self()};
            return liblinux_pal_thread_setname(&self, name);
        }
        case 16: {
            char name[16];
            int rc = liblinux_pal_thread_getname(name);
            if (rc)
                return rc;
            return __arch_copy_to_user((void *)x[1], name, sizeof name) ? -14 : 0;
        }
        default:
            return -38;
        }
    case FL_capget:
    case FL_capset: {
        unsigned header[2], data[6];
        if (__arch_copy_from_user(header, (void *)x[0], 8))
            return -14;
        if (header[1] != 0 && header[1] != (unsigned)pid)
            return -1;
        if (header[0] != 0x20080522 && header[0] != 0x20071026)
            return -22;
        if (nr == FL_capget) {
            for (int i = 0; i < 2; i++) {
                data[i * 3] = cred.effective >> (32 * i);
                data[i * 3 + 1] = cred.allowed >> (32 * i);
                data[i * 3 + 2] = cred.inheritable >> (32 * i);
            }
            return __arch_copy_to_user((void *)x[1], data, sizeof data) ? -14 : 0;
        }
        if (__arch_copy_from_user(data, (void *)x[1], sizeof data))
            return -14;
        uint64_t eff = data[0] | ((uint64_t)data[3] << 32);
        uint64_t permitted = data[1] | ((uint64_t)data[4] << 32);
        uint64_t inh = data[2] | ((uint64_t)data[5] << 32);
        if ((permitted & ~cred.allowed) || (eff & ~permitted) ||
            (inh & ~(cred.allowed | cred.inheritable)) ||
            (inh & ~(cred.bounding | cred.inheritable)))
            return -1;
        cred.effective = eff;
        cred.allowed = permitted;
        cred.inheritable = inh;
        cred.ambient &= inh & permitted;
        return 0;
    }
    default:
        return -38;
    }
}
