// SPDX-License-Identifier: GPL-2.0-only
// Zircon a45e68f1 arm64/restricted.cc saves the interrupted SPSR on a
// kick/exception but accepts only NZCV on AArch64 re-entry. Do this on
// kernel output, before a signal frame or clone can inherit reserved bits.
// Never use this to accept a malformed userspace rt_sigreturn frame.
static unsigned restricted_exit_flags(zx_restricted_state_t *state, int reason) {
    if (reason != ZX_RESTRICTED_REASON_SYSCALL && reason != ZX_RESTRICTED_REASON_KICK &&
        reason != ZX_RESTRICTED_REASON_EXCEPTION)
        return 0;
    unsigned extra = state->cpsr & ~0xf0000000u;
    state->cpsr &= 0xf0000000u;
    return extra;
}

// ARM64 Linux fault signals. Only decode a restricted exception report,
// never a kick, an enter failure, or a synthetic Zircon policy exception.
struct fl_fault {
    unsigned sig, code;
    uint64_t addr;
    uint32_t esr;
};

static struct fl_fault decode_fault(uint32_t type, uint32_t esr, uint64_t pc, uint64_t far) {
    unsigned ec = esr >> 26, fsc = esr & 63;
    switch (type) {
    case ZX_EXCP_UNDEFINED_INSTRUCTION:
        return (struct fl_fault){4, 1, pc, 0}; // SIGILL, ILL_ILLOPC
    case ZX_EXCP_SW_BREAKPOINT:
        return (struct fl_fault){5, 1, pc, 0}; // SIGTRAP, TRAP_BRKPT
    case ZX_EXCP_HW_BREAKPOINT:
        if (ec == 0x32) // software step
            return (struct fl_fault){5, 2, pc, 0};
        return (struct fl_fault){5, 4, ec == 0x34 ? far : pc, 0};
    case ZX_EXCP_UNALIGNED_ACCESS:
        return (struct fl_fault){7, 1, ec == 0x26 ? pc : far, esr};
    case ZX_EXCP_GENERAL:
        if (ec == 0x2c) { // ARM64 floating point exception
            unsigned code = esr & 1 ? 7 : esr & 2 ? 3 : esr & 4 ? 4 :
                            esr & 8 ? 5 : esr & 16 ? 6 : 14;
            return (struct fl_fault){8, code, pc, 0};
        }
        if (ec == 0x22 || ec == 0x26)
            return (struct fl_fault){7, 1, ec == 0x26 ? pc : far, esr};
        if (ec != 0x20 && ec != 0x24)
            break;
        // Lower-EL instruction/data abort.
        /* fall through */
    case ZX_EXCP_FATAL_PAGE_FAULT:
        if (fsc == 0x21)
            return (struct fl_fault){7, 1, far, esr}; // BUS_ADRALN
        if (fsc == 0x10 || (fsc >= 0x14 && fsc <= 0x1f))
            return (struct fl_fault){7, 2, far, esr}; // BUS_ADRERR
        if (fsc == 0x11)
            return (struct fl_fault){11, 9, far, esr}; // SEGV_MTESERR
        // Access flag / permission faults vs. address size / translation.
        return (struct fl_fault){11, (fsc >= 8 && fsc <= 15) ? 2u : 1u, far, esr};
    }
    return (struct fl_fault){0};
}

// Caller holds gate. Synchronous faults must reach the faulting thread
// before it resumes. Linux force_sig_fault forces the default action when
// blocked or ignored. A worker must never just disappear from a live group.
static void deliver_fault_locked(int tid, zx_restricted_state_t *r, struct simd *fp,
                                 struct image init, struct image ld, struct fl_fault f) {
    unsigned index = f.sig - 1;
    struct guest_action a = dispositions[index];
    if (a.handler <= 1 || (blocked & (1UL << index))) {
#ifdef LOG
        LOG("FL_FAULT_KILL pid=%d tid=%d sig=%u handler=%lx blocked=%d\n", pid, tid, f.sig,
            (unsigned long)a.handler, !!(blocked & (1UL << index)));
#endif
        terminate_guest_locked(f.sig);
        return;
    }
    int info[32] = {(int)f.sig, 0, (int)f.code};
    uint64_t addr = f.addr;
    int memory_fault = f.sig == 7 || f.sig == 11;
    if (!(a.flags & 0x800) && memory_fault && !(addr & (1UL << 55)))
        addr &= 0x00ffffffffffffffUL; // arm64 untagged_addr without SA_EXPOSE_TAGBITS
    memcpy(info + 4, &addr, sizeof addr);
    if (build_arm64_frame(r, fp, init, ld, a, info, blocked, memory_fault ? f.addr : 0, f.esr)) {
#ifdef LOG
        LOG("FL_FAULT_FRAME_FAIL pid=%d tid=%d sig=%u\n", pid, tid, f.sig);
#endif
        terminate_guest_locked(11);
        return;
    }
    signals[fl_thread_slot(tid, pid)].mask = blocked;
    if (a.flags & 0x80000000u)
        dispositions[index].handler = 0;
}
