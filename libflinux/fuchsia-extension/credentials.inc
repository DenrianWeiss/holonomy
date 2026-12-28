// SPDX-License-Identifier: GPL-2.0-only
// Process-local guest credentials. The runner serializes changes under its
// gate and snapshots this entire object at fork. No Zircon rights are granted.
struct guest_identity {
    int nice;
    // uid/gid are effective IDs for Binder, guest_ids() and permission checks.
    unsigned uid, gid, ruid, rgid, suid, sgid;
#define FL_GUEST_GROUPS_CAP 128u
    unsigned groups[FL_GUEST_GROUPS_CAP], count, bits, creation_mask;
    unsigned dumpable;
    uint64_t allowed, effective, inheritable, ambient, bounding;
};
static struct guest_identity cred = {
    .dumpable = 1, .bounding = (1UL << 41) - 1,
    .creation_mask = 0022, .allowed = (1UL << 41) - 1, .effective = (1UL << 41) - 1
};

enum {
    FL_SEC_NOROOT = 1, FL_SEC_NO_SETUID_FIXUP = 4,
    FL_SEC_KEEP_CAPS = 16, FL_SEC_KEEP_CAPS_LOCKED = 32
};

#define GUEST_CAP_SYS_NICE_MASK (1ULL << 23)
#define GUEST_CAP_WAKE_ALARM_MASK (1ULL << 35)

static inline uint64_t guest_nice_to_rlim(int nice) {
    return (uint64_t)(20 - nice);
}

static inline int guest_nice_can_lower(int old_nice, int new_nice, uint64_t rlim_nice, uint64_t eff_caps) {
    if (new_nice >= old_nice || (eff_caps & GUEST_CAP_SYS_NICE_MASK))
        return 1;
    return guest_nice_to_rlim(new_nice) <= rlim_nice;
}

// Linux 6.6 user_check_sched_setscheduler(): caller capabilities against the
// target thread's current policy, parameters and shared process rlimits.
static inline long guest_sched_user_check(unsigned pol, unsigned reset, int rt_prio, int nice,
                                         unsigned old_pol, unsigned old_rt_prio, int old_nice,
                                         unsigned old_reset, uint64_t rlim_rtprio,
                                         uint64_t rlim_nice, uint64_t eff_caps, int same_owner) {
    if (eff_caps & GUEST_CAP_SYS_NICE_MASK)
        return 0;
    int priv = !same_owner;
    if (pol == 0 || pol == 3) {
        if (nice < old_nice && !guest_nice_can_lower(old_nice, nice, rlim_nice, 0))
            priv = 1;
    } else if (pol == 1 || pol == 2) {
        if (pol != old_pol && !rlim_rtprio)
            priv = 1;
        if (rt_prio > (int)old_rt_prio && (uint64_t)rt_prio > rlim_rtprio)
            priv = 1;
    } else if (pol == 6) {
        priv = 1;
    }
    if (old_pol == 5 && pol != 5 && guest_nice_to_rlim(old_nice) > rlim_nice)
        priv = 1;
    if (old_reset && !reset)
        priv = 1;
    return priv ? -1 : 0;
}

static inline unsigned long guest_online_cpu_mask(unsigned ncpus) {
    if (!ncpus)
        return 1UL;
    return ncpus >= 64 ? ~0UL : (1UL << ncpus) - 1;
}

// Linux 6.6 security/commoncap.c, cap_emulate_setxuid(). Losing the last
// root ID and losing the effective root ID have distinct consequences.
static void guest_fix_uid(unsigned real, unsigned effective, unsigned saved) {
    if (cred.bits & FL_SEC_NO_SETUID_FIXUP)
        return;
    if ((!cred.ruid || !cred.uid || !cred.suid) && real && effective && saved) {
        if (!(cred.bits & FL_SEC_KEEP_CAPS))
            cred.allowed = cred.effective = 0;
        cred.ambient = 0;
    }
    if (!cred.uid && effective)
        cred.effective = 0;
    if (cred.uid && !effective)
        cred.effective = cred.allowed;
}

// Linux 6.6 kernel/sys.c. Validate all requested IDs against the unmodified
// triplet. Only setre*id and setres*id accept the 32-bit -1 sentinel.
static long guest_set_ids(long nr, const uint64_t *x) {
    int user = nr == FL_setuid || nr == FL_setreuid || nr == FL_setresuid;
    unsigned real = user ? cred.ruid : cred.rgid;
    unsigned effective = user ? cred.uid : cred.gid;
    unsigned saved = user ? cred.suid : cred.sgid;
    int capable = !!(cred.effective & (1UL << (user ? 7 : 6)));
    unsigned a = x[0], b = x[1], c = x[2];
    if (nr == FL_setuid || nr == FL_setgid) {
        if (a == ~0u)
            return -22;
        if (capable)
            real = saved = a;
        else if (a != real && a != saved)
            return -1;
        effective = a;
    } else if (nr == FL_setreuid || nr == FL_setregid) {
        if (!capable && a != ~0u && a != real && a != effective)
            return -1;
        if (!capable && b != ~0u && b != real && b != effective && b != saved)
            return -1;
        if (b != ~0u)
            effective = b;
        if (a != ~0u || (b != ~0u && b != real))
            saved = effective;
        if (a != ~0u)
            real = a;
    } else {
        if (!capable) {
            for (unsigned i = 0; i < 3; ++i) {
                unsigned id = x[i];
                if (id != ~0u && id != real && id != effective && id != saved)
                    return -1;
            }
        }
        if (a != ~0u)
            real = a;
        if (b != ~0u)
            effective = b;
        if (c != ~0u)
            saved = c;
    }
    // kernel/cred.c commit_creds: a change of effective or filesystem IDs
    // clears dumpability. Guest fsuid/fsgid follow their effective IDs.
    if (effective != (user ? cred.uid : cred.gid))
        cred.dumpable = 0;
    if (user) {
        guest_fix_uid(real, effective, saved);
        cred.ruid = real;
        cred.uid = effective;
        cred.suid = saved;
    } else {
        cred.rgid = real;
        cred.gid = effective;
        cred.sgid = saved;
    }
    return 0;
}

static long guest_get_res_ids(int user, const uint64_t *x) {
    unsigned ids[] = {user ? cred.ruid : cred.rgid, user ? cred.uid : cred.gid,
                      user ? cred.suid : cred.sgid};
    for (unsigned i = 0; i < 3; ++i)
        if (__arch_copy_to_user((void *)x[i], &ids[i], sizeof ids[i]))
            return -14;
    return 0;
}

static long guest_groups(long nr, const uint64_t *x) {
    int count = (int)x[0];
    if (nr == FL_getgroups) {
        if (count < 0 || (count && (unsigned)count < cred.count))
            return -22;
        if (count && cred.count &&
            __arch_copy_to_user((void *)x[1], cred.groups, sizeof *cred.groups * cred.count))
            return -14;
        return cred.count;
    }
    if (count < 0 || (unsigned)count > FL_GUEST_GROUPS_CAP)
        return -22;
    if (!(cred.effective & (1UL << 6)))
        return -1;
    unsigned groups[FL_GUEST_GROUPS_CAP];
    if (count && (!x[1] || __arch_copy_from_user(groups, (void *)x[1], sizeof *groups * count)))
        return -14;
    for (int i = 0; i < count; ++i)
        if (groups[i] == ~0u)
            return -22;
    // kernel/groups.c sorts the list before committing it, retaining duplicates.
    for (unsigned gap = (unsigned)count / 2; gap; gap /= 2) {
        for (unsigned i = gap; i < (unsigned)count; ++i) {
            unsigned v = groups[i], j = i;
            while (j >= gap && groups[j - gap] > v) {
                groups[j] = groups[j - gap];
                j -= gap;
            }
            groups[j] = v;
        }
    }
    if (count)
        memcpy(cred.groups, groups, sizeof *groups * count);
    cred.count = count;
    return 0;
}

static long guest_securebits(unsigned operation, uint64_t value) {
    switch (operation) {
    case 7: // PR_GET_KEEPCAPS
        return !!(cred.bits & FL_SEC_KEEP_CAPS);
    case 8: // PR_SET_KEEPCAPS
        if (value > 1)
            return -22;
        if (cred.bits & FL_SEC_KEEP_CAPS_LOCKED)
            return -1;
        cred.bits = (cred.bits & ~FL_SEC_KEEP_CAPS) | (value ? FL_SEC_KEEP_CAPS : 0);
        return 0;
    case 27: // PR_GET_SECUREBITS
        return cred.bits;
    case 28: // PR_SET_SECUREBITS
        if (!(cred.effective & (1UL << 8)) || (value & ~0xffULL) ||
            ((value ^ cred.bits) & ((cred.bits & 0xaa) >> 1)) ||
            ((cred.bits & 0xaa) & ~value))
            return -1;
        cred.bits = value;
        return 0;
    default:
        return -22;
    }
}

static void guest_exec_ids(void) {
    // Linux 6.6 cap_bprm_creds_from_file() for a plain exec with no file caps
    // and no ELF set-id elevation (this runner never elevates ELF set-id).
    int is_setid = cred.uid != cred.ruid || cred.gid != cred.rgid;
    int eff_root = !(cred.bits & FL_SEC_NOROOT) && cred.uid == 0;
    uint64_t permitted = 0;
    if (!(cred.bits & FL_SEC_NOROOT) && (cred.uid == 0 || cred.ruid == 0))
        permitted = cred.bounding | cred.inheritable;
    uint64_t ambient = is_setid ? 0 : cred.ambient;
    cred.dumpable = cred.uid == cred.ruid && cred.gid == cred.rgid;
    cred.suid = cred.uid;
    cred.sgid = cred.gid;
    cred.bits &= ~FL_SEC_KEEP_CAPS;
    cred.allowed = permitted | ambient;
    cred.effective = eff_root ? cred.allowed : ambient;
    cred.ambient = ambient & cred.allowed;
}
