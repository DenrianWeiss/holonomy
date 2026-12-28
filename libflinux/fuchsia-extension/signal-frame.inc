// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6.127 arch/arm64/kernel/signal.c, native AArch64 ABI. Restricted
// execution exposes FPSIMD and NZCV, not SVE/SME or privileged PSTATE bits.
struct fl_rt_frame {
    int info[32];
    struct {
        uint64_t flags, link;
        struct fl_altstack stack;
        uint64_t mask, unused[15];
        struct {
            uint64_t fault, regs[31], sp, pc, pstate;
            _Alignas(16) struct {
                uint32_t magic, size, fpsr, fpcr;
                unsigned char vregs[512];
                uint32_t esr_magic, esr_size;
                uint64_t esr;
                uint32_t end_magic, end_size;
                unsigned char unused[4096 - 552];
            } extra;
        } mc;
    } uc;
    uint64_t prev_fp, prev_lr;
};
_Static_assert(offsetof(struct fl_rt_frame, uc.mc) == 304 &&
               offsetof(struct fl_rt_frame, uc.mc.extra) == 592 &&
               offsetof(struct fl_rt_frame, prev_fp) == 4688 &&
               sizeof(struct fl_rt_frame) == 4704, "Linux arm64 rt_sigframe");

static uintptr_t sigtramp;
// A separate read/execute-only guest page in the interpreter VMAR, included
// in fork snapshots and destroyed with that image on exec.
static int make_sigtramp(zx_handle_t region) {
    if (sigtramp)
        return 0;
    static const uint32_t code[] = {0xd2800008u | (FL_rt_sigreturn << 5), 0xd4000001u};
    zx_handle_t vmo;
    if (zx_vmo_create(4096, 0, &vmo))
        return -12;
    if (zx_vmo_write(vmo, code, 0, sizeof code)) {
        zx_handle_close(vmo);
        return -5;
    }
    if (zx_vmo_replace_as_executable(vmo, ZX_HANDLE_INVALID, &vmo))
        return -13;
    uintptr_t addr;
    int rc = zx_vmar_map(region, ZX_VM_PERM_READ | ZX_VM_PERM_EXECUTE, 0, vmo, 0, 4096, &addr);
    zx_handle_close(vmo);
    if (rc)
        return -12;
    sigtramp = addr;
    return 0;
}

// vm_write can bypass guest permissions. The guest gate keeps all VMARs
// stable until delivery/return finishes. Query only VMARs touched by this
// frame, at most once each, and discard every mapping before gate release.
enum { SIGNAL_REGIONS = 5 };
struct signal_region {
    zx_handle_t handle;
    zx_info_vmar_t area;
    struct snapshot_storage storage;
    size_t count;
};
struct signal_view {
    struct signal_region region[SIGNAL_REGIONS];
};
static void signal_view_release(struct signal_view *v) {
    for (unsigned i = 0; i < SIGNAL_REGIONS; ++i)
        free_snapshot_storage(&v->region[i].storage);
}
static int signal_view_init(struct signal_view *v, struct image init, struct image ld) {
    zx_handle_t regions[SIGNAL_REGIONS] = {init.region, ld.region, stack_region,
                                           guest_arena(), guest_low_arena()};
    for (unsigned i = 0; i < SIGNAL_REGIONS; ++i) {
        struct signal_region *r = &v->region[i];
        r->handle = regions[i];
        if (r->handle && (r->handle == zx_vmar_root_self() ||
            zx_object_get_info(r->handle, ZX_INFO_VMAR, &r->area, sizeof r->area, NULL, NULL)))
            return -14;
    }
    return 0;
}
static int signal_access(struct signal_view *v, uintptr_t addr, size_t size, unsigned required) {
    // Only allocation hints survive the gate. A forked AppSpawn child may
    // have thousands of library segments in a single mmap arena.
    static size_t hints[SIGNAL_REGIONS];
    if (!addr || !size || size > UINTPTR_MAX - addr)
        return 0;
    for (unsigned i = 0; i < SIGNAL_REGIONS; ++i) {
        struct signal_region *r = &v->region[i];
        if (!r->handle || addr < r->area.base || addr - r->area.base >= r->area.len ||
            size > r->area.len - (addr - r->area.base))
            continue;
        if (!r->count) {
            if (snapshot_vmars(&r->storage, &r->count, &r->handle, 1, hints[i]))
                return 0;
            hints[i] = r->count >= 16384 - 64 ? 16384 : r->count + 64;
        }
        for (size_t j = 0; j < r->count; ++j) {
            const zx_info_maps_t *m = &r->storage.maps[j];
            if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || addr < m->base || addr - m->base >= m->size)
                continue;
            if ((m->u.mapping.mmu_flags & required) != required)
                return 0;
            size_t n = m->size - (addr - m->base);
            if (n >= size)
                return 1;
            size -= n;
            addr += n;
        }
        return 0;
    }
    return 0;
}

static int signal_pc(struct signal_view *v, uintptr_t pc) {
    return !(pc & 3) && pc >= 4096 && signal_access(v, pc, 4, ZX_VM_PERM_EXECUTE);
}

// Caller holds gate. Do not mutate the registers or consume the signal
// until the complete frame is visible on the guest stack.
static int build_arm64_frame(zx_restricted_state_t *r, struct simd *fp,
                             struct image init, struct image ld, struct guest_action a,
                             const int info[32], uint64_t saved_mask, uint64_t fault, uint32_t esr) {
    struct fl_rt_frame f = {0};
    fl_altstack_save(&f.uc.stack);
    struct fl_altstack *alt = &f.uc.stack;
    int on_alt = alt->size && r->sp > alt->sp && r->sp - alt->sp <= alt->size;
    alt->flags = (alt->flags & (1u << 31)) | (!alt->size ? 2 : on_alt ? 1 : 0);
    int switch_stack = (a.flags & 0x08000000) && alt->size && !on_alt;
    uintptr_t top = switch_stack ? alt->sp + alt->size : r->sp;
    if (top < sizeof f || (switch_stack && top < alt->sp))
        return -14;
    uintptr_t addr = (top - sizeof f) & ~15UL;
    struct signal_view view __attribute__((cleanup(signal_view_release))) = {0};
    if (((switch_stack || on_alt) && addr < alt->sp) || signal_view_init(&view, init, ld) ||
        !signal_access(&view, addr, sizeof f, ZX_VM_PERM_WRITE) || !signal_pc(&view, a.handler))
        return -14;
    if (a.flags & 0x04000000) {
        if (!signal_pc(&view, a.restorer))
            return -14;
    } else if (make_sigtramp(ld.region)) {
        return -12;
    }
    memcpy(f.info, info, sizeof f.info);
    f.uc.mask = saved_mask;
    f.uc.mc.fault = fault;
    if (esr) {
        f.uc.mc.extra.esr_magic = 0x45535201; // Linux arm64 ESR_MAGIC
        f.uc.mc.extra.esr_size = 16;
        f.uc.mc.extra.esr = esr;
    }
    memcpy(f.uc.mc.regs, r->x, sizeof r->x);
    f.uc.mc.sp = r->sp;
    f.uc.mc.pc = r->pc;
    f.uc.mc.pstate = r->cpsr;
    f.uc.mc.extra.magic = 0x46508001;
    f.uc.mc.extra.size = 528;
    memcpy(f.uc.mc.extra.vregs, fp->data, 512);
    memcpy(&f.uc.mc.extra.fpcr, fp->data + 512, 4);
    memcpy(&f.uc.mc.extra.fpsr, fp->data + 520, 4);
    f.prev_fp = r->x[29];
    f.prev_lr = r->x[30];
    if (__arch_copy_to_user((void *)addr, &f, sizeof f))
        return -14;
    r->x[0] = info[0];
    if (a.flags & 4) {
        r->x[1] = addr;
        r->x[2] = addr + offsetof(struct fl_rt_frame, uc);
    }
    r->x[29] = addr + offsetof(struct fl_rt_frame, prev_fp);
    r->x[30] = a.flags & 0x04000000 ? a.restorer : sigtramp;
    r->pc = a.handler;
    r->sp = addr;
    if (alt->flags & (1u << 31))
        fl_altstack_restore(NULL);
    blocked |= a.mask;
    if (!(a.flags & 0x40000000))
        blocked |= 1UL << (info[0] - 1);
    return 0;
}

static int build_signal_frame(zx_restricted_state_t *r, struct simd *fp,
                              struct image init, struct image ld, struct guest_action a,
                              const int info[32], uint64_t saved_mask) {
    return build_arm64_frame(r, fp, init, ld, a, info, saved_mask, 0, 0);
}

// arm64 sigcontext.__reserved is a sequence of aligned _aarch64_ctx
// records. A handler may rearrange them. Parse only the local copy and
// validate the entire chain before changing any live guest state.
static const unsigned char *frame_fpsimd(const struct fl_rt_frame *f) {
    const unsigned char *p = (const void *)&f->uc.mc.extra;
    const unsigned char *fpsimd = NULL;
    size_t left = sizeof f->uc.mc.extra;
    while (left >= 8) {
        uint32_t magic, size;
        memcpy(&magic, p, 4);
        memcpy(&size, p + 4, 4);
        if (!magic)
            return size ? NULL : fpsimd;
        if (size > left)
            return NULL;
        if (magic == 0x46508001) {
            if (fpsimd || size != 528)
                return NULL;
            fpsimd = p;
        } else if (magic != 0x45535201 || size != 16) {
            return NULL;
        }
        p += size;
        left -= size;
    }
    return NULL;
}

static int restore_signal_frame(zx_restricted_state_t *r, struct simd *fp,
                                struct image init, struct image ld) {
    struct fl_rt_frame f;
    size_t bytes = offsetof(struct fl_rt_frame, prev_fp);
    struct signal_view view __attribute__((cleanup(signal_view_release))) = {0};
    if ((r->sp & 15) || signal_view_init(&view, init, ld) ||
        !signal_access(&view, r->sp, bytes, ZX_VM_PERM_READ) ||
        __arch_copy_from_user(&f, (const void *)r->sp, bytes))
        return -14;
    if ((f.uc.mc.pstate & ~0xf0000000UL) || !signal_pc(&view, f.uc.mc.pc) ||
        !f.uc.mc.sp || !signal_access(&view, f.uc.mc.sp - 1, 1, ZX_VM_PERM_WRITE))
        return -22;
    const unsigned char *fpsimd = frame_fpsimd(&f);
    if (!fpsimd)
        return -22;
    unsigned mode = f.uc.stack.flags & ~(1U << 31);
    if (mode == 2)
        f.uc.stack = (struct fl_altstack){0};
    else if (mode > 1 || f.uc.stack.size < 5120 ||
             !signal_access(&view, f.uc.stack.sp, f.uc.stack.size, ZX_VM_PERM_WRITE))
        return -22;
    f.uc.stack.padding = 0;
    fl_altstack_restore(&f.uc.stack);
    blocked = f.uc.mask & ~((1UL << 8) | (1UL << 18));
    memcpy(r->x, f.uc.mc.regs, sizeof r->x);
    r->pc = f.uc.mc.pc;
    r->sp = f.uc.mc.sp;
    r->cpsr = f.uc.mc.pstate;
    memcpy(fp->data, fpsimd + 16, 512);
    memset(fp->data + 512, 0, 16);
    memcpy(fp->data + 512, fpsimd + 12, 4);
    memcpy(fp->data + 520, fpsimd + 8, 4);
    return 0;
}
