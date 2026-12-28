// SPDX-License-Identifier: GPL-2.0-only
// Only ordinary priority buckets and CPU subset profiles are inherited by
// supervisors. The guest gate keeps thread identity stable during a move.
unsigned guest_masks[CG_CPU_MASKS];
static unsigned cg_current_mask(void) {
    return tasks && tasks->cpuset.mounted ?
        tasks->cpuset.groups[tasks->cpuset.member[pid]].cpus : cg_cpu_all();
}
static unsigned cg_current_shares(void) {
    return tasks && tasks->cpu.mounted ?
        tasks->cpu.groups[tasks->cpu.member[pid]].shares : 1024;
}
static unsigned cg_priority(unsigned shares, unsigned requested) {
    unsigned ceiling = shares == 256 ? 0 : shares == 512 ? 1 : 2;
    unsigned bucket = requested && requested <= 2 ? requested - 1 : 2;
    return guest_qos_profiles[bucket < ceiling ? bucket : ceiling];
}
static int cg_qos_apply(unsigned long long cref, unsigned thread, unsigned profile, unsigned level) {
    (void)profile;
    return fl_lock_qos_apply(cref, thread, cg_priority(cg_current_shares(), level), level);
}
static int cg_affinity_slot(unsigned slot, unsigned mask) {
    unsigned n = zx_system_get_num_cpus(), index = CG_CPU_MASKS, cover = CG_CPU_MASKS, cover_bits = ~0u;
    for (unsigned i = 1; i < CG_CPU_MASKS; ++i) {
        unsigned pm = cg_profile_mask(n, i);
        if (!pm || !guest_masks[i])
            continue;
        if (pm == mask) {
            index = i;
            break;
        }
        if ((pm & mask) == mask) {
            unsigned bits = (unsigned)__builtin_popcount(pm);
            if (bits < cover_bits) {
                cover_bits = bits;
                cover = i;
            }
        }
    }
    if (!slot || !mask)
        return -EINVAL;
    if (index == CG_CPU_MASKS)
        index = cover;
    if (index == CG_CPU_MASKS || !guest_masks[index])
        return -EOPNOTSUPP;
    struct fl_qos_task *q = guest_qos_tasks + slot;
    if (!q->thread)
        return -ESRCH;
    if (zx_object_set_profile(q->thread, guest_masks[index], 0))
        return -EACCES;
    fl_guest_affinity_seed(slot == 1 ? (unsigned)pid : FL_PID_LIMIT + slot - 2, mask);
    return 0;
}
static int cg_setaffinity(unsigned target, unsigned long mask) {
    unsigned allowed = cg_current_mask();
    if (!allowed)
        return -EOPNOTSUPP;
    mask &= allowed;
    if (!mask)
        return -EINVAL;
    return cg_affinity_slot(target ? fl_thread_slot(target, pid) : current_prctl_slot(), mask);
}
static int cg_cpu_slot(unsigned slot, int set, unsigned value) {
    struct fl_qos_task *q = guest_qos_tasks + slot;
    return set ? cg_affinity_slot(slot, value) :
        fl_lock_qos_apply(q->cref, q->thread, cg_priority(value, q->applied), q->applied);
}
static int cg_apply(unsigned id, int set, unsigned old, unsigned next) {
    if (old == next)
        return 0;
    // A different supervisor owns foreign thread handles. Do not change
    // membership when its effective profile cannot be changed atomically.
    if (id != (unsigned)pid)
        return -EOPNOTSUPP;
    unsigned prior[FL_THREAD_SLOTS] = {0};
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        if (!guest_qos_tasks[i].thread)
            continue;
        int rc = 0;
        unsigned long mask = 0;
        if (set)
            rc = zircon_linux_task_affinity(i == 1 ? (unsigned)pid : FL_PID_LIMIT + i - 2, &mask, 0);
        if (!rc)
            rc = cg_cpu_slot(i, set, next);
        if (rc) {
            for (unsigned j = 1; j < i; ++j)
                if (prior[j] && cg_cpu_slot(j, set, prior[j]))
                    rc = -EIO;
            return rc;
        }
        prior[i] = set ? (unsigned)mask : old;
    }
    return 0;
}
static int cg_thread_start(unsigned slot) {
    unsigned cpus = cg_current_mask();
    unsigned mask = fl_guest_affinity_current() & cpus;
    int rc = 0;
    if (cpus && (cpus != cg_cpu_all() || mask != cpus))
        rc = cg_affinity_slot(slot, mask ? mask : cpus);
    unsigned shares = cg_current_shares();
    if (!rc && shares != 1024)
        rc = cg_cpu_slot(slot, 0, shares);
    return rc;
}
