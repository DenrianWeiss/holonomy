// SPDX-License-Identifier: GPL-2.0-only
// VOL_AL00 7.0: sysmgr/include/intapi/mem/{jitfort,copgtable}.h and
// kernel/include/mapi/uapi/hmkernel/jitfort.h. One vspace per supervisor.
// The guest gate serializes transitions. A fresh fork supervisor starts
// without the parent's page table or per-thread writing state.
enum {
    JF_MANAGE = 0, JF_ENABLE = 1, JF_DISABLE = 2,
    JF_SWITCH_IN = 3, JF_SWITCH_OUT = 4, JF_CREATE = 5, JF_DESTROY = 6,
    JF_PAC = 7, JF_VERSION = 8, JF_EXEC = 'E', JF_INTERFACE = 'F',
    JF_ENCAPS_EXEC = 1, JF_ENCAPS_INTERFACE = 2,
    JF_NONE = 0, JF_DUAL = 1, JF_MOUNT = 2, JF_POEV1 = 3
};
struct jitfort_state {
    unsigned created, users;
    struct guest_jit_space space;
    unsigned char active[FL_THREAD_SLOTS];
};
// Implementations must check the calling identity on each request. Only a
// trusted backend can set global policy (0..2) and alter per-thread mappings.
// A successful control operation means that the change has taken effect.
struct jitfort_backend {
    unsigned version, pac_mask;
    int (*authorize)(unsigned permission);
    int (*control)(unsigned sub, uint64_t arg, unsigned slot);
    const struct guest_jit_windows *windows;
};
static struct jitfort_state jitfort_space;
// A board-specific provider can define a static const struct
// jitfort_backend jitfort_pal in this build-time header. No guest callback,
// runtime flag or process identity can install a backend.
#ifdef FL_JITFORT_BACKEND_HEADER
#include FL_JITFORT_BACKEND_HEADER
#else
// No JIT signing/PAC context or thread-local secondary translation table
// is provided by the current Zircon restricted execution interface.
static const struct jitfort_backend jitfort_pal = {.version = JF_NONE};
#endif

static int jitfort_permission(const struct jitfort_backend *b, unsigned permission) {
    if (permission != JF_ENCAPS_EXEC && permission != JF_ENCAPS_INTERFACE)
        return -22;
    // An assigned guest profile can restrict a board's decision, never
    // supply a missing backend or override a denial by that backend.
    if (fl_encaps.type && !encaps_enabled(&fl_encaps,
            permission == JF_ENCAPS_EXEC ? EC_FORT_EXEC : EC_FORT_INTERFACE))
        return -13;
    return b->authorize ? b->authorize(permission) : -13;
}
int guest_jitfort_authorize(unsigned permission) {
    return jitfort_permission(&jitfort_pal, permission);
}

static int jitfort_available(const struct jitfort_backend *b) {
    return b->version > JF_NONE && b->version <= JF_POEV1 && b->control && b->authorize &&
           b->windows && b->windows->enter && b->windows->leave && b->windows->verify;
}
long guest_jitfort_reserve(size_t size) {
    if (!jitfort_space.created || !jitfort_available(&jitfort_pal))
        return -95;
    return guest_jit_reserve(&jitfort_space.space, size);
}
static int jitfort_finish_write(struct jitfort_state *s, unsigned slot, int discard) {
    int rc = guest_jit_leave(&s->space, slot, discard);
    // A verifier error after the board revoked access still closes the
    // write window. A failed revocation keeps it active for forced cleanup.
    if (!guest_jit_active(&s->space, slot)) {
        s->active[slot] = 0;
        --s->users;
    }
    return rc;
}
static long jitfort_dispatch(struct jitfort_state *s, const struct jitfort_backend *b,
                             unsigned slot, uint64_t sub, uint64_t arg) {
    // As in Starnix's sys_prctl, only consume arguments defined by the
    // option. Ark uses variadic prctl calls without zeroing trailing words.
    switch (sub) {
    case JF_PAC:
        // OH security_code_signature jit_fort_helper.h tests both HWCAP
        // bits. A negative errno would be interpreted as PAC support.
        return jitfort_available(b) ? b->pac_mask & 0xc0000000u : 0;
    case JF_VERSION:
        return jitfort_available(b) ? b->version : JF_NONE;
    case JF_EXEC:
        return jitfort_permission(b, JF_ENCAPS_EXEC);
    case JF_INTERFACE:
        return jitfort_permission(b, JF_ENCAPS_INTERFACE);
    case JF_MANAGE:
        if (arg > 1)
            return -22;
        break;
    case JF_ENABLE:
    case JF_DISABLE:
        arg = 0;
        break;
    case JF_CREATE:
    case JF_DESTROY:
    case JF_SWITCH_IN:
    case JF_SWITCH_OUT:
        if (!jitfort_available(b))
            return -95;
        arg = 0;
        break;
    default:
        return -22;
    }
    if (!b->control)
        return -95;
    if (!slot || slot >= FL_THREAD_SLOTS)
        return -22;
    if (sub <= JF_DISABLE)
        return b->control(sub, arg, slot);

    // Revoking interface permission must not prevent a writer from
    // switching out or prevent an existing table from being reclaimed.
    if (sub == JF_CREATE || sub == JF_SWITCH_IN) {
        int rc = jitfort_permission(b, JF_ENCAPS_INTERFACE);
        if (rc)
            return rc;
    }
    if (sub == JF_CREATE) {
        // Ark JitFort::InitJitFortResource deliberately calls twice.
        if (s->created)
            return -17;
    } else if (!s->created) {
        return -22;
    }
    if (sub == JF_DESTROY && s->users)
        return -11;
    if (sub == JF_SWITCH_IN && s->active[slot])
        return -16;
    if (sub == JF_SWITCH_OUT && !s->active[slot])
        return -22;
    if (sub == JF_SWITCH_OUT)
        return jitfort_finish_write(s, slot, 0);
    int rc = sub == JF_SWITCH_IN ? guest_jit_enter(&s->space, slot)
                                 : b->control(sub, 0, slot);
    if (rc)
        return rc;
    switch (sub) {
    case JF_CREATE:
        s->space = (struct guest_jit_space){.authorize = b->authorize, .windows = b->windows};
        s->created = 1;
        break;
    case JF_DESTROY:
        guest_jit_release(&s->space);
        s->space = (struct guest_jit_space){0};
        s->created = 0;
        break;
    case JF_SWITCH_IN:
        s->active[slot] = 1;
        ++s->users;
        break;
    }
    return 0;
}
static int jitfort_thread_exit(unsigned slot) {
    if (slot >= FL_THREAD_SLOTS)
        return -22;
    if (!jitfort_space.active[slot])
        return 0;
    return jitfort_finish_write(&jitfort_space, slot, 1);
}
static int jitfort_exec(unsigned slot) {
    int rc = jitfort_thread_exit(slot);
    if (rc || !jitfort_space.created)
        return rc;
    return jitfort_dispatch(&jitfort_space, &jitfort_pal, slot, JF_DESTROY, 0);
}
