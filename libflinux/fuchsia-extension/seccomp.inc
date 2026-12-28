// SPDX-License-Identifier: GPL-2.0-only
// Huawei 6.6 kernel/seccomp.c and include/uapi/linux/seccomp.h.
// Guest LP64 ABI. Keep program memory private to the Zircon supervisor.
enum {
    SC_KILL_THREAD = 0, SC_TRAP = 0x30000, SC_ERRNO = 0x50000,
    SC_NOTIFY = 0x7fc00000, SC_TRACE = 0x7ff00000, SC_LOG = 0x7ffc0000,
    SC_ALLOW = 0x7fff0000, SC_KILL_PROCESS = 0x80000000u, SC_ARM64 = 0xc00000b7u,
};
struct sc_data {
    int32_t nr;
    uint32_t arch;
    uint64_t pc, args[6];
};
_Static_assert(sizeof(struct sc_data) == 64 && sizeof(struct fl_insn) == 8, "ARM64 filter ABI");

static long seccomp_filter(unsigned flags, uintptr_t program, unsigned *length) {
    if ((flags & ~63u) || ((flags & 25) == 9) || ((flags & 40) == 32))
        return -22;
    // No guest listener FD implementation. A notification without a
    // listener is denied with ENOSYS, just as for a detached listener.
    if (flags & 8)
        return -95;
    struct { uint16_t len, pad[3]; uintptr_t insns; } desc;
    if (!program || __arch_copy_from_user(&desc, (void *)program, sizeof desc))
        return -14;
    *length = desc.len;
    if (!desc.len || desc.len > FL_CBPF_MAX)
        return -22;
    if (!filter_nnp() && !(cred.effective & (1UL << 21))) // CAP_SYS_ADMIN
        return -13;
    size_t size = desc.len * sizeof(struct fl_insn);
    struct fl_insn *owned = malloc(size);
    if (!owned)
        return -12;
    int rc = !desc.insns || __arch_copy_from_user(owned, (void *)desc.insns, size)
                 ? -14 : fl_bpf_validate(owned, desc.len);
    if (!rc)
        rc = filter_install(owned, desc.len, flags);
    free(owned);
    return rc;
}
static long guest_seccomp(unsigned op, unsigned flags, uintptr_t arg) {
    if (op == 1) {
        unsigned len = 0;
        long rc = seccomp_filter(flags, arg, &len);
        static atomic_uint samples[2];
        unsigned n = atomic_fetch_add(&samples[rc != 0], 1) + 1;
        if (!(n & (n - 1)))
            LOG("FL_FILTER_INSTALL pid=%d len=%u flags=%x rc=%ld samples=%u\n",
                pid, len, flags, rc, n);
        return rc;
    }
    if (flags)
        return -22;
    if (!op)
        return arg ? -22 : filter_strict();
    if (op == 2) {
        uint32_t action;
        if (!arg || __arch_copy_from_user(&action, (void *)arg, sizeof action))
            return -14;
        switch (action) {
        case SC_KILL_PROCESS: case SC_KILL_THREAD: case SC_TRAP:
        case SC_ERRNO: case SC_TRACE: case SC_LOG: case SC_ALLOW:
            return 0;
        default:
            return -95;
        }
    }
    if (op == 3) {
        const uint16_t sizes[] = {80, 24, sizeof(struct sc_data)};
        return !arg || __arch_copy_to_user((void *)arg, sizes, sizeof sizes) ? -14 : 0;
    }
    return -22;
}
