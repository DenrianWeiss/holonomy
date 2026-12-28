// SPDX-License-Identifier: GPL-2.0-only
// musl ParamWorkSpace CheckAndExtendSpace (param_base.c) grows the 64-slot
// workSpace array without a lock: it frees the old array before publishing the
// new one, while GetWorkSpace reads the array pointer and slot 0 without a
// barrier. With concurrent SELinux-label workspace additions, a reader holding
// the previous array address reads a slot overwritten by jemalloc's UAF
// quarantine sentinel (0x6b6b...) and dereferences it in FindTrieNode.
// Pre-size the table to PARAM_MAX_SELINUX_LABEL (256) right after
// InitParamWorkSpace returns via an in-memory PLT GOT interposer on the exact
// verified libbegetutil Build ID. Arrays are allocated by guest calloc and old
// arrays are retained (at most 1536 bytes per process across 64/128/192 steps;
// one 512-byte initial array here), so no concurrent or external reader can
// observe reclaimed slot storage. Nothing on disk is modified.

#define PARAM_WS_GOT_OFF 0x27280u
#define PARAM_WS_CALLOC_PLT 0x25100u
#define PARAM_WS_GETWS_PLT 0x25850u
#define PARAM_WS_TRAMP_WORDS 66u
#define PARAM_WS_MAGIC 0x50415753u
#define PARAM_WS_MAGIC_OFF (PARAM_WS_TRAMP_WORDS * 4u)
#define PARAM_WS_MAX_SLOTS 256u

static void param_ws_mov64(uint32_t *w, unsigned base, unsigned reg, uint64_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        uint32_t op = i ? 0xf2800000u : 0xd2800000u;
        w[base + i] = op | (i << 21) | (((uint32_t)(value >> (16 * i))) & 0xffffu) << 5 | reg;
    }
}

size_t fl_param_ws_trampoline_build(uint32_t *w, size_t cap, uint64_t orig_init,
                                    uint64_t calloc_plt, uint64_t getws_plt) {
    static const uint32_t skeleton[PARAM_WS_TRAMP_WORDS] = {
        0xa9bc7bfdu, 0x910003fdu, 0xa90153f3u, 0xa9025bf5u,
        0, 0, 0, 0, 0xd63f0120u, 0xb90033e0u,
        0, 0, 0, 0, 0xd63f0120u, 0xb40005a0u,
        0xb9400008u, 0x36000568u, 0xaa0003f3u, 0xf9408674u, 0xb4000514u,
        0xb9410275u, 0x710402bfu, 0x540004a2u,
        0, 0, 0, 0, 0xd2802000u, 0xd2800101u, 0xd63f0120u, 0xb40003a0u,
        0xaa0003f6u, 0x5280000fu, 0xf9408674u, 0xb4000334u, 0xb9410275u,
        0x710402bfu, 0x540002c2u, 0x340002b5u, 0xd2800009u,
        0xeb15013fu, 0x540000a2u, 0xf8697a8au, 0xf8297acau, 0x91000529u,
        0x17fffffbu, 0x9104226bu, 0xc85ffd6du, 0xeb1401bfu, 0x540000e1u,
        0xc80efd76u, 0x350000aeu, 0x9104026bu, 0x5280200cu, 0x889ffd6cu,
        0x14000004u, 0x110005efu, 0x710021ffu, 0x54fffce3u,
        0xb94033e0u, 0xa94153f3u, 0xa9425bf5u, 0xa8c47bfdu, 0xd65f03c0u, 0xd503201fu,
    };
    if (!w || cap < PARAM_WS_TRAMP_WORDS)
        return 0;
    memcpy(w, skeleton, sizeof skeleton);
    param_ws_mov64(w, 4, 9, orig_init);
    param_ws_mov64(w, 10, 9, getws_plt);
    param_ws_mov64(w, 24, 9, calloc_plt);
    return PARAM_WS_TRAMP_WORDS;
}

struct param_ws_image {
    uint32_t code[PARAM_WS_TRAMP_WORDS];
    uint32_t magic;
    uint64_t root;
};
_Static_assert(__builtin_offsetof(struct param_ws_image, magic) == PARAM_WS_MAGIC_OFF,
               "workspace marker layout");
_Static_assert(__builtin_offsetof(struct param_ws_image, root) == (PARAM_WS_TRAMP_WORDS + 2) * 4,
               "workspace root layout");

static int param_ws_resolved(uintptr_t base, uintptr_t target) {
    // Initial JUMP_SLOT contains the unrelocated PLT resolver, not Init.
    return target > 0x250a0 && target != base + 0x250a0 && !(target & 3);
}

#ifndef FL_PARAM_WS_HOST_TEST
#include <zircon/syscalls.h>

static zx_handle_t param_ws_region;
static uintptr_t param_ws_code, param_ws_bias, param_ws_root;
static unsigned param_ws_slots;

static void param_ws_report(const char *stage, unsigned slots) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char msg[128];
    int n = snprintf(msg, sizeof msg, "FL_PARAM_WS_GUARD pid=%u stage=%s slots=%u\n",
                     pid, stage, slots);
    if (n > 0 && (size_t)n < sizeof msg)
        zx_debug_write(msg, n);
}

void param_ws_guard_region(zx_handle_t region) {
    param_ws_region = region;
}

static void param_ws_guard_reset(void) {
    param_ws_code = 0;
    param_ws_bias = param_ws_root = 0;
    param_ws_slots = 0;
}

static int param_ws_code_page(uintptr_t at) {
    uint32_t magic = 0;
    return at && !__arch_copy_from_user(&magic, (const void *)(at + PARAM_WS_MAGIC_OFF), 4) &&
           magic == PARAM_WS_MAGIC;
}

// Remember the zero-offset mapping across arbitrarily long dependency loads.
static void param_ws_track(const char *path, uintptr_t addr, uintptr_t offset) {
    if (!path || offset)
        return;
    const char *name = strrchr(path, '/');
    if (!strcmp(name ? name + 1 : path, "libbegetutil.z.so") && addr != param_ws_bias) {
        param_ws_guard_reset();
        param_ws_bias = addr;
    }
}

static void param_ws_guard_check(void) {
    uintptr_t base = param_ws_bias;
    if (!base)
        return;
    uintptr_t got = base + PARAM_WS_GOT_OFF;
    uint64_t orig = 0;
    if (__arch_copy_from_user(&orig, (const void *)got, sizeof orig) ||
        !param_ws_resolved(base, orig))
        return;
    if (orig == param_ws_code) {
        unsigned slots;
        if (param_ws_root && param_ws_slots != PARAM_WS_MAX_SLOTS &&
            !__arch_copy_from_user(&slots, (const void *)(param_ws_root + 256), sizeof slots) &&
            slots && slots != param_ws_slots) {
            param_ws_slots = slots;
            param_ws_report("observed", slots);
        }
        return;
    }
    static const unsigned char build_id[16] = {
        0xa0, 0x23, 0xe2, 0xdf, 0x9c, 0x41, 0xe6, 0x64,
        0x65, 0xca, 0xec, 0x78, 0x8a, 0x5c, 0xc5, 0x74,
    };
    unsigned char got_id[16];
    if (__arch_copy_from_user(got_id, (const void *)(base + 0x344), sizeof got_id) ||
        memcmp(got_id, build_id, sizeof got_id))
        return;
    if (param_ws_code_page(orig)) {
        uint64_t saved_root = 0;
        __arch_copy_from_user(&saved_root,
                              (const void *)(orig + __builtin_offsetof(struct param_ws_image, root)),
                              sizeof saved_root);
        param_ws_root = saved_root;
        param_ws_code = orig;
        param_ws_bias = base;
        return;
    }
    // Match the ROM getter before observing the workspace. No guest writes here.
    static const uint32_t getter[] = {0xb00017e8, 0x913ba100, 0xd65f03c0};
    uint32_t probe[3];
    uintptr_t ld_base = orig - 0x208e34;
    if (orig < 0x208e34 || (ld_base & 4095) ||
        __arch_copy_from_user(probe, (const void *)(ld_base + 0x209cd8), sizeof probe) ||
        memcmp(probe, getter, sizeof getter))
        return;
    param_ws_root = ld_base + 0x506ee8;
    struct param_ws_image full = {.magic = PARAM_WS_MAGIC, .root = param_ws_root};
    if (!fl_param_ws_trampoline_build(full.code, PARAM_WS_TRAMP_WORDS, orig,
                                      base + PARAM_WS_CALLOC_PLT, base + PARAM_WS_GETWS_PLT))
        return;
    zx_handle_t vmo = ZX_HANDLE_INVALID;
    if (zx_vmo_create(4096, 0, &vmo))
        return;
    int ok = !zx_vmo_write(vmo, &full, 0, sizeof full) &&
             !zx_vmo_replace_as_executable(vmo, ZX_HANDLE_INVALID, &vmo);
    uintptr_t addr = 0;
    if (ok)
        ok = !zx_vmar_map(param_ws_region ? param_ws_region : arena,
                          ZX_VM_PERM_READ | ZX_VM_PERM_EXECUTE, 0, vmo, 0, 4096, &addr);
    zx_handle_close(vmo);
    if (!ok || !addr)
        return;
    size_t written = 0;
    int installed = 0, restore_failed = 0;
    if (zx_process_write_memory(zx_process_self(), got, &addr, sizeof addr, &written) == ZX_OK &&
        written == sizeof addr) {
        installed = 1;
    } else {
        zx_handle_t reg = inside(got, sizeof addr) ? arena :
                          (low && low_range(got, sizeof addr) ? low : 0);
        uintptr_t page = got & ~4095UL;
        unsigned orig_prot = 0;
        for (struct movable *m = private_maps; m; m = m->next) {
            if (got >= m->start && got < m->end) {
                orig_prot = m->prot & 7u;
                break;
            }
        }
        if (reg && !zx_vmar_protect(reg, ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, page, 4096)) {
            memcpy((void *)got, &addr, sizeof addr);
            if (!orig_prot || zx_vmar_protect(reg, orig_prot, page, 4096))
                restore_failed = 1;
            installed = 1;
        }
    }
    if (installed) {
        param_ws_code = addr;
        param_ws_bias = base;
        param_ws_report(restore_failed ? "protect-restore" : "installed", 0);
    } else {
        zx_vmar_unmap(param_ws_region ? param_ws_region : arena, addr, 4096);
        param_ws_report("map-failed", 0);
    }
}
#endif
