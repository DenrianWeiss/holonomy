// SPDX-License-Identifier: GPL-2.0-only
// Huawei 6.6 kernel/futex/{syscalls,core}.c, include/uapi/linux/futex.h.
// Each guest TID has its own registration. A new fork runner starts empty.
struct guest_robust_head {
    uintptr_t next;
    int64_t offset;
    uintptr_t pending;
};
_Static_assert(sizeof(struct guest_robust_head) == 24, "ARM64 robust_list_head");
static uintptr_t robust_heads[FL_THREAD_SLOTS];
static zx_handle_t robust_image, robust_ld;

static void guest_robust_images(zx_handle_t image, zx_handle_t ld) {
    robust_image = image;
    robust_ld = ld;
}

static long guest_robust_list(int tid, long nr, uint64_t *x) {
    size_t size = sizeof(struct guest_robust_head);
    if (nr == FL_set_robust_list && x[1] != size)
        return -22;
    int target = nr == FL_get_robust_list && (int)x[0] ? (int)x[0] : tid;
    unsigned slot = fl_thread_slot(target, pid);
    GATE_LOCK();
    if (!slot || !signals[slot].live) {
        int sid, group;
        // Do not disclose another process's addresses without a ptrace
        // permission check across supervisors.
        int foreign = !slot && !fl_session_query(target, &sid, &group);
        GATE_UNLOCK();
        return foreign ? -1 : -3;
    }
    if (nr == FL_set_robust_list) {
        robust_heads[slot] = x[0]; // the kernel does not dereference until teardown
        GATE_UNLOCK();
        return 0;
    }
    uintptr_t head = robust_heads[slot];
    GATE_UNLOCK();
    if (liblinux_pal_copy_to_user((void *)x[2], &size, sizeof size) ||
        liblinux_pal_copy_to_user((void *)x[1], &head, sizeof head))
        return -14;
    return 0;
}

struct robust_view {
    zx_info_vmar_t regions[5];
    zx_handle_t handles[5];
    struct snapshot_storage storage;
    size_t count;
};
static int robust_inside(const struct robust_view *v, uintptr_t address, size_t size) {
    for (unsigned i = 0; i < 5; ++i) {
        const zx_info_vmar_t *r = &v->regions[i];
        if (size <= r->len && address >= r->base && address - r->base <= r->len - size)
            return 1;
    }
    return 0;
}
static int robust_regions(struct robust_view *v) {
    const zx_handle_t regions[] = {robust_image, robust_ld, guest_arena(), stack_region, guest_low_arena()};
    memcpy(v->handles, regions, sizeof regions);
    for (unsigned i = 0; i < 5; ++i)
        if (regions[i] && zx_object_get_info(regions[i], ZX_INFO_VMAR, &v->regions[i],
                                             sizeof v->regions[i], NULL, NULL))
            return -14;
    return 0;
}
static int futex_writable(struct robust_view *v, uintptr_t address) {
    if ((address & 3) || !robust_inside(v, address, sizeof(uint32_t)))
        return -14;
    // Atomic owner death cannot be implemented with a read/write pair.
    // Serialize against guest mmap, mprotect and munmap with gate. Check
    // mapping permissions before CAS, including for a malformed guest list.
    if (!v->count) {
        // A robust list may cross guest VMARs. Scan all five once, without
        // walking the supervisor ROM. Retain only the capacity estimate.
        static _Thread_local size_t hint;
        if (snapshot_vmars(&v->storage, &v->count, v->handles, 5, hint ? hint : 512)) {
            if (snapshot_maps(&v->storage, &v->count))
                return -14;
        } else {
            hint = v->count + 64;
        }
    }
    for (size_t j = 0; j < v->count; ++j) {
        const zx_info_maps_t *m = v->storage.maps + j;
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || address < m->base ||
            address - m->base >= m->size)
            continue;
        if ((m->u.mapping.mmu_flags & 3) != 3)
            return -14;
        uint32_t probe;
        return liblinux_pal_copy_from_user(&probe, (const void *)address, sizeof probe) ? -14 : 0;
    }
    return -14;
}
static int futex_pi_release(uintptr_t address, unsigned tid, int death);
static int robust_word(struct robust_view *v, unsigned tid, uintptr_t raw, int64_t offset,
                       int pending) {
    const uint32_t waiters = 0x80000000u, died = 0x40000000u;
    uintptr_t entry = raw & ~1UL, address;
    int pi = raw & 1;
    if (offset >= 0 ? __builtin_add_overflow(entry, (uintptr_t)offset, &address)
                    : __builtin_sub_overflow(entry, 0UL - (uintptr_t)offset, &address))
        return -14;
    if (futex_writable(v, address))
        return -14;
    if (pi)
        return futex_pi_release(address, tid, 1);
    _Atomic uint32_t *word = (_Atomic uint32_t *)address;
    uint32_t old = atomic_load(word);
    for (;;) {
        unsigned owner = old & 0x3fffffff;
        if (!owner && pending) {
            zircon_guest_wake(address, 1, UINT32_MAX);
            return 0;
        }
        if (owner != tid)
            return 0;
        if (atomic_compare_exchange_strong(word, &old, (old & waiters) | died)) {
            if (old & waiters)
                zircon_guest_wake(address, 1, UINT32_MAX);
            return 0;
        }
    }
}
static void robust_release(unsigned slot) {
    uintptr_t head = robust_heads[slot];
    robust_heads[slot] = 0;
    if (!head)
        return;
    struct robust_view view = {0};
    if (robust_regions(&view))
        return;
    struct guest_robust_head h;
    if (!robust_inside(&view, head, sizeof h) ||
        liblinux_pal_copy_from_user(&h, (void *)head, sizeof h))
        return;
    unsigned tid = slot == 1 ? (unsigned)pid : FIRST_TID + slot - 2;
    uintptr_t raw = h.next, pending = h.pending & ~1UL;
    for (unsigned i = 0; i < 2048 && (raw & ~1UL) != head; ++i) {
        uintptr_t entry = raw & ~1UL, next;
        int bad = !robust_inside(&view, entry, sizeof next) ||
                  liblinux_pal_copy_from_user(&next, (void *)entry, sizeof next);
        if (entry != pending && robust_word(&view, tid, raw, h.offset, 0))
            goto out;
        if (bad)
            goto out;
        raw = next;
    }
    if (pending)
        robust_word(&view, tid, h.pending, h.offset, 1);
out:
    free_snapshot_storage(&view.storage);
}
static void robust_shutdown_locked(void) {
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i)
        if (robust_heads[i])
            robust_release(i);
}
static void guest_robust_shutdown(void) {
    GATE_LOCK();
    robust_shutdown_locked();
    GATE_UNLOCK();
}
