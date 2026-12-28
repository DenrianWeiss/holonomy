// One supervisor-only table per boot. A score is guest process metadata;
// it never modifies a host process or Zircon job. Each parent owns its child
// handles until successful wait. Fork publishes the slot before
// launching the child so init need not wait for the child's signal server.
struct oom_slot {
    _Atomic uint32_t adjustment; // score and privileged floor, biased by 1000
    _Atomic unsigned uid, gid;
};
struct lmk_shared {
    _Atomic int64_t next_scan_ns;
    _Atomic int64_t next_kill_ns;
    _Atomic uint64_t victim; // generation and PID published together
    _Atomic uint64_t kills;
};
enum { OOM_LMK_OFF = (sizeof(struct oom_slot) * FL_PID_LIMIT + sizeof(struct task_table) + 63) & ~63UL };
enum { OOM_BYTES = (OOM_LMK_OFF + sizeof(struct lmk_shared) + 8191) & ~4095UL };
static struct oom_slot *oom_slots;
static struct lmk_shared *lmk_sh;
static zx_handle_t oom_table;
static int oom_attach(zx_handle_t table) {
    int owner = !table;
    if (owner && zx_vmo_create(OOM_BYTES, 0, &table))
        return -12;
    uintptr_t addr;
    _Static_assert(OOM_LMK_OFF + sizeof(struct lmk_shared) <= OOM_BYTES, "guest OOM LMK tail");
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, table, 0,
                    OOM_BYTES, &addr)) {
        zx_handle_close(table);
        return -12;
    }
    oom_slots = (void *)addr;
    oom_table = table;
    init_task_limits();
    tasks = (void *)(oom_slots + FL_PID_LIMIT);
    lmk_sh = (void *)((char *)oom_slots + OOM_LMK_OFF);
    if (owner) {
        memset(lmk_sh, 0, sizeof *lmk_sh);
        oom_slots[1].adjustment = (1000u << 16) | 1000u;
        task_publish(1, cred.ruid, 1);
        oom_slots[1].uid = cred.uid;
        oom_slots[1].gid = cred.gid;
    }
    return 0;
}
static int oom_fork(int child, zx_handle_t *out) {
    if (child < 2 || child >= FL_PID_LIMIT || !oom_slots || children[child])
        return -22;
    // Production fork reserves its charge before copying any mappings.
    // A supervisor launched directly (no snapshot_guest) still needs one.
    if (!tasks->owner[child])
        task_publish(child, cred.ruid, 1);
    oom_slots[child].adjustment = oom_slots[pid].adjustment;
    oom_slots[child].uid = cred.uid;
    oom_slots[child].gid = cred.gid;
    return zx_handle_duplicate(oom_table, ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | ZX_RIGHT_MAP | ZX_RIGHT_READ |
                               ZX_RIGHT_WRITE, out) ? -12 : 0;
}
int guest_oom_adj(int target, int write, int *value, unsigned *uid, unsigned *gid) {
    if (target <= 0 || target >= FL_PID_LIMIT || !oom_slots)
        return -3;
    int capable = !!(cred.effective & (1UL << 24)); // CAP_SYS_RESOURCE
    if (target != pid) {
        zx_handle_t child = atomic_load(&children[target]);
        if (!child || zx_object_wait_one(child, ZX_PROCESS_TERMINATED, 0, NULL) != ZX_ERR_TIMED_OUT)
            return -3;
        if (write && !capable)
            return -13;
    }
    struct oom_slot *slot = &oom_slots[target];
    if (uid)
        *uid = slot->uid;
    if (gid)
        *gid = slot->gid;
    if (!value)
        return 0;
    uint32_t old = slot->adjustment;
    if (!write) {
        *value = (int)(old & 0xffff) - 1000;
        return 0;
    }
    if (*value < -1000 || *value > 1000)
        return -22;
    uint32_t score = *value + 1000, next;
    do {
        uint32_t floor = old >> 16;
        if (!capable && score < floor)
            return -13;
        next = ((capable ? score : floor) << 16) | score;
    } while (!atomic_compare_exchange_weak(&slot->adjustment, &old, next));
    return 0;
}
