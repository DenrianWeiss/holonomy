// SPDX-License-Identifier: GPL-2.0-only
// Compare only within the matching ROM build. Never emit the guard, its
// location, or register contents at a stack-protector termination.
struct frame_reference {
    uint64_t first;
    unsigned valid, kicks, restores;
};

static int frame_read(uintptr_t at, void *out, size_t n) {
    return at && at <= UINTPTR_MAX - n &&
           !__arch_copy_from_user(out, (const void *)at, n);
}
static int frame_musl(uintptr_t ld) {
    static const unsigned char id[16] = {
        0x8f,0xe2,0xa2,0xd6,0x85,0x3b,0x5f,0xcd,0xb4,0x11,0xa2,0x55,0x8d,0x95,0x92,0x9e
    };
    unsigned char actual[16];
    return ld && ld <= UINTPTR_MAX - 0x21b618 &&
           frame_read(ld + 0x364, actual, sizeof actual) && !memcmp(actual,id,sizeof id);
}
static void frame_baseline(struct frame_reference *ref, uintptr_t ld) {
    // On fresh exec, ld.entry has not run yet. Its zero-initialized BSS
    // cannot serve as evidence of a later modification. Retry at clone.
    if (!ref->valid && frame_musl(ld))
        ref->valid = frame_read(ld + 0x21b610, &ref->first, sizeof ref->first) && ref->first;
}
struct frame_result {
    int global_unchanged, binding, frame_global, frame_reg, frame_zero;
};
static struct frame_result frame_compare(const struct frame_reference *ref, uintptr_t ld,
                                         uintptr_t lr, uintptr_t fp, uintptr_t sp, uint64_t saved) {
    struct frame_result r = {-1,-1,-1,-1,-1};
    uint64_t current, slot, target;
    static const unsigned char id[16] = {
        0x3d,0xcc,0xf7,0x6d,0xdb,0xa7,0xc0,0xa0,0xfb,0xd7,0x48,0x3f,0x0d,0x99,0x88,0x1e
    };
    unsigned char actual[16];
    if (!frame_musl(ld) || !frame_read(ld + 0x21b610, &current, sizeof current))
        return r;
    if (ref->valid)
        r.global_unchanged = current == ref->first;
    if (sp && !(sp & 15) && !(fp & 15) && fp > sp && fp - sp <= 256 &&
        frame_read(fp - 8, &slot, sizeof slot)) {
        r.frame_global = slot == current;
        r.frame_reg = slot == saved;
        r.frame_zero = slot == 0;
    }
    // Match the ROM before inspecting a specific call site's GOT slot.
    static const unsigned char extension_id[16] = {
        0x14,0xe2,0xdd,0x82,0xf6,0xe0,0x38,0x5a,0xa8,0xe4,0x97,0xcb,0xd6,0xcb,0xbc,0x77
    };
    static const unsigned char component_id[16] = {
        0xc0,0xa5,0x36,0xfa,0xd5,0x85,0x57,0xc7,0x8b,0x76,0x3f,0x88,0x2d,0x01,0xf2,0x18
    };
    static const unsigned char samgr_id[16] = {
        0x34,0x22,0x22,0x00,0xb8,0x74,0x17,0x2f,0x68,0xb8,0x56,0x7f,0xa5,0x25,0x90,0xf6
    };
    static const unsigned char cellular_id[16] = {
        0x55,0x8e,0xd8,0x60,0x9b,0xc0,0x5c,0x09,0xfe,0xde,0x61,0xb1,0x8a,0xc4,0xba,0xb4
    };
    static const unsigned char vsync_id[16] = {
        0x2a,0x31,0x08,0x37,0xdd,0xff,0xd5,0x7a,0xb5,0xbd,0xba,0xfe,0x58,0xe9,0xfa,0x1f
    };
    struct binding_site {
        uintptr_t ret, got, note;
        const unsigned char *build;
    };
    const struct binding_site sites[] = {
        {0x130700, 0x2557e0, 0x30c, id},          // IsNativeSo
        {0x137f24, 0x2557e0, 0x30c, id},          // CheckPathIsSame
        {0x2b888, 0x50ca0, 0x2d4, extension_id},  // OnConfigurationUpdated
        {0x4a9c, 0x9710, 0x2d4, component_id},    // ComponentSchedPlugin::DispatchResource
        {0xbf2ec, 0xdc650, 0x364, samgr_id},      // CommonEvent Want param helper
        {0x82b38, 0x128d40, 0x2d4, cellular_id},  // CellularCallStub::InitDtmfFuncMap helper
        {0x383ec, 0x49738, 0x30c, vsync_id},     // VSyncSampler::GetInstance
    };
    const struct binding_site *site = NULL;
    for (size_t i = 0; i < sizeof sites / sizeof *sites; ++i) {
        if (lr <= sites[i].ret || ((lr - sites[i].ret) & 4095))
            continue;
        uintptr_t start = lr - sites[i].ret;
        if (start <= UINTPTR_MAX - sites[i].got - 8 &&
            frame_read(start + sites[i].note, actual, sizeof actual) &&
            !memcmp(actual, sites[i].build, sizeof actual)) {
            site = &sites[i];
            break;
        }
    }
    if (!site)
        return r;
    uintptr_t base = lr - site->ret, got = site->got;
    if (frame_read(base + got, &target, sizeof target))
        r.binding = target == ld + 0x21b610;
    return r;
}

// The matching musl fclose checks both links before unlinking a FILE,
// then checks the recycled-list head. Only sample these predicates from
// the verified fclose -> abort -> raise stack. Never publish pointers.
static int frame_file_word(uintptr_t ld, uintptr_t at, uintptr_t *value) {
    if ((at & 7) || at > UINTPTR_MAX - 8)
        return 0;
    if (!(at - ld >= 0x216998 && at - ld <= 0x5070f8 - 8) &&
        !(guest_stack_address(at) && guest_stack_address(at + 7)))
        return 0;
    return frame_read(at, value, 8);
}

static int frame_file_link(uintptr_t ld, uintptr_t at, uintptr_t expected) {
    uintptr_t actual;
    return frame_file_word(ld, at, &actual) ? actual == expected : -1;
}

static inline void frame_abort_detail(uintptr_t ld, uintptr_t pc, uintptr_t sp, uintptr_t fp,
                                      int group, int tid) {
    if (!ld || pc - ld != 0x1c45fc || (sp & 15) || sp > UINTPTR_MAX - 0xe0 ||
        fp != sp + 0x80 || !gate_trylock())
        return;
    uintptr_t caller, ret, file, prev, next, head;
    const uintptr_t mask = 0x0000ffffffffffffUL; // PAC in saved LR only
    if (!((stack && sp - (uintptr_t)stack <= STACK_SIZE - 0xe0) ||
          (guest_stack_address(sp) && guest_stack_address(sp + 0xdf))) ||
        !frame_musl(ld) || !frame_read(fp, &caller, 8) || caller != sp + 0xd0 ||
        !frame_read(fp + 8, &ret, 8) || (ret & mask) != ld + 0x16e9d8 ||
        !frame_read(caller + 8, &ret, 8) || (ret & mask) != ld + 0x1c8884 ||
        !frame_read(sp + 0xa0, &file, 8) || !file || file > UINTPTR_MAX - 0x88 ||
        !frame_file_word(ld, file + 0x78, &prev) || !frame_file_word(ld, file + 0x80, &next) ||
        !frame_file_word(ld, ld + 0x4f89d0, &head)) {
        GATE_UNLOCK();
        return;
    }
    int recycled = prev == UINTPTR_MAX && next == UINTPTR_MAX;
    int before = frame_file_link(ld, prev, file);
    int after = !next ? 1 : next > UINTPTR_MAX - 0x78 ? -1 :
                frame_file_link(ld, next + 0x78, file + 0x80);
    int pool = !head ? 1 : head > UINTPTR_MAX - 0x78 ? -1 :
               frame_file_link(ld, head + 0x78, ld + 0x4f89d0);
    GATE_UNLOCK();
    LOG("FL_FCLOSE_CHECK pid=%d tid=%d detached=%d prev_ok=%d next_ok=%d pool_ok=%d\n",
        group, tid, recycled, before, after, pool);
}
