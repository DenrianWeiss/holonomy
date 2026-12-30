#include "ramfb.h"
#include "arm64-hwcap.h"
#ifdef FL_TEE_SIM
#include "../tee-sim/tee.h"
#endif
// Single trusted guest in a disposable QEMU VM. This is not process isolation.
#include "guest.h"
#include "bbox.h"
#include "prelink-fork.h"
#include "../binder/device.h"
#include "script.h"
#include <liblinux/fl_port.h>
#include <liblinux/rtc.h>
#include <liblinux/dac.h>
#include <liblinux/caps.h>
#include "policy.h"
#include <liblinux/vfs.h>
#include <liblinux/thread.h>
#include <liblinux/kmsg-ring.h>
#ifdef FL_TRACE_PORT_ENABLED
#include "trace-port.h"
#endif
#include <zircon/processargs.h>
#include <assert.h>
long guest_bpf(unsigned long cmd, uintptr_t attr, size_t size);
int bpf_mount_bpffs_flags(const char *target, unsigned long flags, const char *options);
#include "fl_abi.h"
#include <elf.h>
#include <stdio.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls-next.h>
zx_handle_t fl_kmsg_vmo_handle;
zx_handle_t fl_kmsg_event_handle;
struct fl_kmsg_ring *fl_kmsg_ring_map;
struct simd {
    _Alignas(16) unsigned char data[528];
};
extern int fl_enter(struct simd *);

#define LOG(...)                                                                                   \
    do {                                                                                           \
        char line[448];                                                                            \
        snprintf(line, sizeof line, __VA_ARGS__);                                                  \
        zx_debug_write(line, strlen(line));                                                        \
    } while (0)
#define TRY(expr)                                                                                  \
    do {                                                                                           \
        int rc = (expr);                                                                           \
        if (rc) {                                                                                  \
            LOG("FL_ERROR line=%d status=%d\n", __LINE__, rc);                                     \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
#define UP(n) (((n) + 4095UL) & ~4095UL)
#define DOWN(n) ((n) & ~4095UL)
#define CAN                                                                                        \
    (ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE | ZX_VM_CAN_MAP_EXECUTE | ZX_VM_CAN_MAP_SPECIFIC)
#include <threads.h>
static int pid; // initialized by fork.inc
static mtx_t gate;
#include <stdatomic.h>
// Busy samples read owner_tid from the high word and the last boundary
// syscall number from the low word. Both are published on every acquire
// and cleared unconditionally before release.
static _Thread_local uint64_t gate_boundary;
static _Thread_local unsigned gate_thread_tid;
// PAL callbacks also run on service threads that share guest TID zero.
// Track ownership on the actual Zircon thread, independently of guest IDs.
static _Thread_local int gate_owned_here;
static _Atomic unsigned gate_owner_tid;
static _Atomic int64_t gate_owner_ns;
static _Atomic uint64_t gate_sample;
#define GATE_LOCK() gate_acquire()
#define GATE_UNLOCK() gate_release()
static void gate_note_owner(void) {
    gate_owned_here = 1;
    unsigned tid = gate_thread_tid;
    atomic_store_explicit(&gate_owner_tid, tid, memory_order_relaxed);
    atomic_store_explicit(&gate_owner_ns, zx_clock_get_monotonic(), memory_order_relaxed);
    atomic_store_explicit(&gate_sample,
                          ((uint64_t)tid << 32) | (gate_boundary ? (uint32_t)gate_boundary : 0),
                          memory_order_relaxed);
}
static void gate_acquire(void) {
    // Record the owner seen on entry, not the one after we take the gate.
    // This is a snapshot, not a claim that it held the lock throughout.
    uint64_t prev = gate_boundary ? atomic_load_explicit(&gate_sample, memory_order_relaxed) : 0;
    zx_time_t before = prev ? zx_clock_get_monotonic() : 0;
    if (mtx_lock(&gate) != thrd_success)
        __builtin_trap();
    gate_note_owner();
    if (before) {
        zx_time_t acquired = atomic_load_explicit(&gate_owner_ns, memory_order_relaxed);
        if (acquired - before >= 100000000) {
            static unsigned delayed;
            unsigned n = ++delayed;
            if (n <= 16 || !(n & (n - 1)))
                LOG("FL_GATE_WAIT pid=%d tid=%u nr=%u ms=%ld wait_ms=%ld prev_tid=%u prev_nr=%u n=%u\n",
                    pid, gate_thread_tid, (unsigned)gate_boundary, (long)(acquired / 1000000),
                    (long)((acquired - before) / 1000000), (unsigned)(prev >> 32), (unsigned)prev, n);
        }
    }
}
static int gate_trylock(void) {
    if (mtx_trylock(&gate) != thrd_success)
        return 0;
    gate_note_owner();
    return 1;
}
static void gate_release(void) {
    // Record a single uninterrupted hold. A waiter can observe many owners.
    zx_time_t since = atomic_load_explicit(&gate_owner_ns, memory_order_relaxed);
    zx_time_t now = gate_boundary && since ? zx_clock_get_monotonic() : 0;
    static unsigned slow;
    unsigned ordinal = now - since >= 50000000 ? ++slow : 0;
    atomic_store_explicit(&gate_sample, 0, memory_order_relaxed);
    atomic_store_explicit(&gate_owner_tid, 0, memory_order_relaxed);
    atomic_store_explicit(&gate_owner_ns, 0, memory_order_relaxed);
    gate_owned_here = 0;
    mtx_unlock(&gate);
    if (ordinal && (ordinal <= 24 || !(ordinal & (ordinal - 1))))
        LOG("FL_GATE_HOLD pid=%d tid=%u nr=%u start_ms=%ld hold_ms=%ld n=%u\n",
            pid, gate_thread_tid, (unsigned)gate_boundary, (long)(since / 1000000),
            (long)((now - since) / 1000000), ordinal);
}
struct image {
    uintptr_t base, entry, phdr, phnum;
    zx_handle_t region;
};
// Share complete, immutable PT_LOAD pages with the disk pager. Keep both
// partial pages private so adjacent segments and BSS have their original
// padding even when virtual and file addresses differ by a page.
static size_t share_segment(const struct file *file, size_t pos, size_t off, size_t size,
                            size_t span, unsigned flags, zx_handle_t region) {
    if ((flags & ZX_VM_PERM_WRITE) || ((pos ^ off) & 4095) || size < 4096)
        return 0;
    size_t head = UP(pos) - pos;
    size_t full = DOWN(size - head);
    if (!full)
        return 0;
    zx_handle_t pages = volume_slice(file, off + head, full);
    if (!pages)
        return 0;
    if ((flags & ZX_VM_PERM_EXECUTE) &&
        zx_vmo_replace_as_executable(pages, ZX_HANDLE_INVALID, &pages))
        return 0;
    zx_handle_t edge;
    if (zx_vmo_create(span, 0, &edge)) {
        zx_handle_close(pages);
        return 0;
    }
    size_t tail = size - head - full;
    uintptr_t address;
    int rc = 0;
    if (head)
        rc = zx_vmo_write(edge, file->data + off, pos - DOWN(pos), head);
    if (!rc && tail)
        rc = zx_vmo_write(edge, file->data + off + head + full, UP(pos) - DOWN(pos) + full, tail);
    if (!rc && (flags & ZX_VM_PERM_EXECUTE)) {
        zx_handle_t executable = 0;
        rc = zx_vmo_replace_as_executable(edge, ZX_HANDLE_INVALID, &executable);
        edge = executable;
    }
    if (!rc)
        rc = zx_vmar_map(region, flags, DOWN(pos), edge, 0, span, &address);
    if (edge)
        zx_handle_close(edge);
    if (!rc) {
        uintptr_t reservation = address;
        rc = zx_vmar_map(region, (flags & ~ZX_VM_SPECIFIC) | ZX_VM_SPECIFIC_OVERWRITE,
                         UP(pos), pages, 0, full, &address);
        if (rc)
            zx_vmar_unmap(region, reservation, span);
    }
    zx_handle_close(pages);
    return rc ? 0 : full;
}

static int load_at(const struct file *file, struct image *out, uintptr_t preferred,
                   zx_handle_t *window) {
    const unsigned char *data = file->data;
    size_t len = file->size, shared = 0;
    const Elf64_Ehdr *eh = (const void *)data;
    if (len < sizeof *eh || eh->e_type != ET_DYN || eh->e_phentsize != sizeof(Elf64_Phdr) ||
        eh->e_phoff > len || eh->e_phnum > (len - eh->e_phoff) / sizeof(Elf64_Phdr))
        return 1;
    const Elf64_Phdr *ph = (const void *)(data + eh->e_phoff);
    zx_handle_t region;
    uintptr_t base;
    zx_info_vmar_t root;
    if (window && *window) {
        zx_info_vmar_t info;
        TRY(zx_object_get_info(*window, ZX_INFO_VMAR, &info, sizeof info, NULL, NULL));
        if (info.len != FL_LOADER_WINDOW || (preferred && preferred != info.base))
            return 1;
        base = info.base;
        region = *window;
        *window = ZX_HANDLE_INVALID;
    } else if (!preferred ||
               zx_object_get_info(zx_vmar_root_self(), ZX_INFO_VMAR, &root, sizeof root, NULL, NULL) ||
               preferred < root.base ||
               zx_vmar_allocate(zx_vmar_root_self(), CAN | ZX_VM_SPECIFIC, preferred - root.base,
                                FL_LOADER_WINDOW, &region, &base))
        TRY(zx_vmar_allocate(zx_vmar_root_self(), CAN, 0, FL_LOADER_WINDOW, &region, &base));
    for (unsigned i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || !ph[i].p_memsz)
            continue;
        size_t pos = ph[i].p_vaddr, off = ph[i].p_offset, size = ph[i].p_filesz;
        if (off > len || size > len - off || size > ph[i].p_memsz || pos >= FL_LOADER_WINDOW ||
            ph[i].p_memsz > FL_LOADER_WINDOW - pos)
            return 1;
        size_t span = UP(pos + ph[i].p_memsz) - DOWN(pos);
        unsigned flags = ZX_VM_SPECIFIC | ZX_VM_PERM_READ;
        if (ph[i].p_flags & PF_W)
            flags |= ZX_VM_PERM_WRITE;
        if (ph[i].p_flags & PF_X) {
            if (ph[i].p_flags & PF_W)
                return 1;
            flags |= ZX_VM_PERM_EXECUTE;
        }
        size_t mapped = share_segment(file, pos, off, size, span, flags, region);
        if (mapped) {
            shared += mapped;
            continue;
        }
        zx_handle_t vmo;
        TRY(zx_vmo_create(span, 0, &vmo));
        TRY(zx_vmo_write(vmo, data + off, pos - DOWN(pos), size));
        if (flags & ZX_VM_PERM_EXECUTE)
            TRY(zx_vmo_replace_as_executable(vmo, ZX_HANDLE_INVALID, &vmo));
        uintptr_t addr;
        TRY(zx_vmar_map(region, flags, DOWN(pos), vmo, 0, span, &addr));
        zx_handle_close(vmo);
    }

    if (shared >= 1024 * 1024)
        LOG("FL_ELF shared_pages=%zu\n", shared / 4096);
    *out = (struct image){base, base + eh->e_entry, base + eh->e_phoff, eh->e_phnum, region};
    return 0;
}
#ifdef FL_CORE_IMAGES
extern int hub_volume_attach(zx_handle_t channel);
// Only the original runner receives the two PID 1 executable/interpreter
// pairs. Fork snapshots never inherit the bootstrap channel or these handles.
struct core_images {
    uint64_t sizes[4];
    zx_handle_t vmos[4];
};
static int receive_core_images(struct core_images *images) {
    zx_handle_t channel = zx_take_startup_handle(PA_HND(PA_USER0, 4));
    if (!channel)
        return 1;
    uint32_t bytes = 0, count = 0;
    int rc = zx_channel_read(channel, 0, images->sizes, images->vmos, sizeof images->sizes,
                             4, &bytes, &count);
    if (rc || bytes != sizeof images->sizes || count != 4 || hub_volume_attach(channel)) {
        zx_handle_close(channel);
        for (unsigned i = 0; !rc && i < count; i++)
            zx_handle_close(images->vmos[i]);
        return 1;
    }
    return 0;
}
static int load_core_image(struct core_images *images, unsigned index, const struct file *file,
                           struct image *out) {
    zx_handle_t vmo = images->vmos[index];
    images->vmos[index] = ZX_HANDLE_INVALID;
    uint64_t size;
    uintptr_t addr;
    int rc = !file->data || !file->size || images->sizes[index] != file->size ||
             zx_vmo_get_size(vmo, &size) || size < file->size ||
             zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ, 0, vmo, 0, file->size, &addr);
    zx_handle_close(vmo);
    if (rc)
        return 1;
    // A private file record prevents volume_slice from substituting pager
    // pages for bytes delivered through liblinux_vfs_read.
    struct file source = *file;
    source.data = (const unsigned char *)addr;
    rc = memcmp(source.data, file->data, file->size) || load_at(&source, out, 0, NULL);
    TRY(zx_vmar_unmap(zx_vmar_root_self(), addr, file->size));
    return rc;
}
#endif
static _Thread_local uint64_t blocked;
#include "credentials.inc"
#include "access-ids.inc"
unsigned guest_creation_mode(unsigned mode) {
    return mode & ~cred.creation_mask;
}
uintptr_t block_page;
static int block_restore(uintptr_t);
static void block_futex_boundary(int);
static void block_transition(int);
#include "probe-pacing.h"
static void pace_observer(zx_time_t start, unsigned rows, unsigned batch) {
    if (rows && !(rows % batch)) {
        zx_time_t due = probe_emit_deadline(start, rows, batch);
        if (due > zx_clock_get_monotonic())
            zx_nanosleep(due);
    }
}
static int fork_hold_peers(void);
static void fork_release_peers(void);
#include "fork.inc"
static unsigned cgroup_handle_provider(unsigned id) {
    if (!id || id >= FL_PID_LIMIT)
        return 0;
    zx_handle_t p = id == (unsigned)pid ? zx_process_self() : atomic_load(&children[id]);
    zx_handle_t dup = 0;
    if (!p || zx_handle_duplicate(p, ZX_RIGHT_SAME_RIGHTS, &dup))
        return 0;
    return dup;
}
// Each guest process owns a separate runner and its own LDK namespace.
// Snapshot under the process gate. Keep the copy in supervisor TLS only.
static int bind_guest_dac(void) {
    unsigned u = cred.uid, g = cred.gid;
    struct lnxbase_cred_dac d = {
        .cnode_idx = pid, .uid = cred.ruid, .suid = cred.suid, .euid = u, .fsuid = u,
        .gid = cred.rgid, .sgid = cred.sgid, .egid = g, .fsgid = g, .umask = cred.creation_mask,
    };
    static _Thread_local char cap_dom_name[128];
    static _Thread_local unsigned cap_dom_sid, cap_dom_valid;
    static _Thread_local unsigned long long cap_dom_mac;
    unsigned long long mac = cred.effective;
    unsigned sid = 0;
    const char *dom = guest_domain();
    if (dom && *dom) {
        if (!cap_dom_valid || strncmp(cap_dom_name, dom, sizeof cap_dom_name)) {
            unsigned dsid = 0;
            unsigned long long dmac = 0;
            if (!security_domain_sid(dom, &dsid) && dsid && !security_cap_mask(dom, &dmac)) {
                (void)fl_caps_domain(dsid, dmac);
                strncpy(cap_dom_name, dom, sizeof cap_dom_name - 1);
                cap_dom_name[sizeof cap_dom_name - 1] = 0;
                cap_dom_sid = dsid;
                cap_dom_mac = dmac;
                cap_dom_valid = 1;
            } else
                cap_dom_valid = 0;
        }
        if (cap_dom_valid) {
            sid = cap_dom_sid;
            mac = cap_dom_mac;
        }
    }
    fl_caps_guest(cred.effective & mac, sid);
    return fl_dac_enter(pid > 0 ? &d : NULL, cred.groups, cred.count);
}
#include <liblinux/trace.h>
// Called only for an explicit diagnostic, while the guest VM gate is held.
static zx_info_maps_t areas[32768];
static size_t trace_snapshot(void) {
    size_t count, available;
    if (zx_object_get_info(zx_process_self(), ZX_INFO_PROCESS_MAPS, areas, sizeof areas,
                           &count, &available) || count != available)
        return 0;
    return count;
}
static uintptr_t trace_snapshot_limit(uintptr_t sp, size_t count) {
    if (sp - (uintptr_t)stack >= STACK_SIZE && !guest_stack_address(sp))
        return 0;
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &areas[i];
        if (m->type == ZX_INFO_MAPS_TYPE_MAPPING && sp - m->base < m->size &&
            (m->u.mapping.mmu_flags & 7) == (ZX_VM_PERM_READ | ZX_VM_PERM_WRITE))
            return m->base + m->size;
    }
    return 0;
}
static uintptr_t trace_limit(uintptr_t sp) {
    if (sp - (uintptr_t)stack >= STACK_SIZE && !guest_stack_address(sp))
        return 0;
    return trace_snapshot_limit(sp, trace_snapshot());
}
// The interpreter is loaded in its own VMAR, outside the mmap registry.
// Every guest thread in this runner shares the same address space and trace_ld.
static _Atomic uintptr_t trace_ld;
static _Atomic uintptr_t trace_app;
static char trace_app_name[80];
uintptr_t guest_interpreter_base(void) {
    return atomic_load_explicit(&trace_ld, memory_order_relaxed);
}
// Convert a file offset to its link-time ELF virtual address using PT_LOAD.
// Returns -1 when the headers cannot be read or no file-backed segment matches.
static int trace_elf_vma_offset(uintptr_t base, uintptr_t file_off, uintptr_t *out) {
    Elf64_Ehdr eh;
    if (__arch_copy_from_user(&eh, (const void *)base, sizeof eh) ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_type != ET_DYN ||
        eh.e_phentsize != sizeof(Elf64_Phdr) || !eh.e_phnum || eh.e_phnum > 32 ||
        eh.e_phoff >= (64UL << 10))
        return -1;
    Elf64_Phdr ph[32];
    if (__arch_copy_from_user(ph, (const void *)(base + eh.e_phoff),
                              eh.e_phnum * sizeof(Elf64_Phdr)))
        return -1;
    for (unsigned i = 0; i < eh.e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD || file_off < ph[i].p_offset ||
            file_off - ph[i].p_offset >= ph[i].p_filesz)
            continue;
        *out = file_off - ph[i].p_offset + ph[i].p_vaddr;
        return 0;
    }
    return -1;
}
// Return a module basename and its ELF VMA offset (pc - load bias), never a
// file offset. The interpreter and modules[] paths already have a load bias.
// After fork, recover it from the inherited file mappings instead.
static const char *trace_module(uintptr_t pc, uintptr_t *offset, uintptr_t *lo, uintptr_t *hi) {
    uintptr_t ld = atomic_load_explicit(&trace_ld, memory_order_relaxed);
    if (ld && pc - ld < (32UL << 20)) {
        *lo = ld;
        *hi = ld + (32UL << 20);
        *offset = pc - ld;
        return "ld-musl-aarch64.so.1";
    }
    uintptr_t app = atomic_load_explicit(&trace_app, memory_order_acquire);
    if (app && trace_app_name[0] && pc - app < FL_LOADER_WINDOW) {
        *lo = app;
        *hi = app + FL_LOADER_WINDOW;
        *offset = pc - app;
        return trace_app_name;
    }
    const char *mod = guest_module(pc, offset, lo, hi);
    if (mod)
        return mod;
    struct guest_vma_info v;
    if (!guest_vma_lookup(pc, &v))
        return NULL;
    if (!v.file) {
        *lo = v.start;
        *hi = v.end;
        *offset = pc - v.start;
        return "anon";
    }
    if (!v.name || v.name[0] != '/' ||
        v.offset > UINTPTR_MAX)
        return NULL;

    *lo = DOWN(pc);
    *hi = v.end;
    *offset = 0;
    uintptr_t base = guest_vma_image_base(pc);
    if (!base) {
        static char alt_names[32][80];
        static unsigned alt_rot;
        unsigned slot = __atomic_fetch_add(&alt_rot, 1u, __ATOMIC_RELAXED) & 31u;
        snprintf(alt_names[slot], sizeof alt_names[slot], "file:%s", strrchr(v.name, '/') + 1);
        *offset = (uintptr_t)v.offset;
        return alt_names[slot];
    }
    *offset = pc - base;
    // Verify the load segment for nonstandard ELF layouts. A mapped header
    // may be unavailable (e.g. PROT_NONE), so keep the load-bias estimate.
    (void)trace_elf_vma_offset(base, (uintptr_t)v.offset, offset);
    return strrchr(v.name, '/') + 1;
}
#ifdef FL_CORE_IMAGES
#include "rs-cache-trace.inc"
#endif
// Caller holds the VM gate. Only module names and offsets are emitted.
static int collect_frames(int tid, const zx_restricted_state_t *state, char *frames, size_t size) {
    struct fl_trace trace = {state->sp, state->x[29], state->pc, trace_limit, trace_module};
    fl_trace_bind(&trace);
    int rc = save_cur_stack_trace_tsk(tid, frames, size, false);
    fl_trace_bind(NULL);
    return rc;
}
// Caller holds the guest gate via gate_trylock. guest_module returns *offset
// from module_elf_vaddr (pc - load_bias, i.e. ELF VMA/vaddr offset matching
// symbol addresses such as 0x236ec). *start ("lo") is m->addr, the individual
// segment mapping base, so pc - lo is NOT the module VMA offset. Interpreter
// code lives outside modules[] and uses pc - trace_ld.
static const char *exit_log_module(uintptr_t pc, uintptr_t *off) {
    uintptr_t lo = 0, hi = 0;
    const char *mod = guest_module(pc, off, &lo, &hi);
    if (mod)
        return mod;
    uintptr_t ld = atomic_load_explicit(&trace_ld, memory_order_relaxed);
    if (ld && pc - ld < 0x220000UL) {
        *off = pc - ld;
        return "ld-musl-aarch64.so.1";
    }
    *off = 0;
    const char *vmod = trace_module(pc, off, &lo, &hi);
    if (vmod)
        return vmod;
    *off = 0;
    return "unknown";
}
static void log_exit_site(long nr, int tid, long code, const zx_restricted_state_t *state) {
    static atomic_uint exits, hap_exits;
    unsigned n = atomic_fetch_add_explicit(&exits, 1, memory_order_relaxed);
    if (n >= 64) {
        if (strcmp(guest_domain(), "u:r:normal_hap:s0") ||
            atomic_fetch_add_explicit(&hap_exits, 1, memory_order_relaxed) >= 48)
            return;
    }
    uintptr_t pc = state->pc & 0x00ffffffffffffffUL;
    uintptr_t lr = state->x[30] & 0x00ffffffffffffffUL;
    uintptr_t poff = 0, loff = 0;
    const char *pmod = NULL, *lmod = NULL;
    char frames[2048] = {0};
    int unwound = -1;
    // Pure modules[] scan and existing unwinder only; never blocks on gate.
    if (gate_trylock()) {
        pmod = exit_log_module(pc, &poff);
        lmod = exit_log_module(lr, &loff);
        unwound = collect_frames(tid, state, frames, sizeof frames);
        GATE_UNLOCK();
    }
    LOG("FL_EXIT_SITE pid=%u tid=%u nr=%ld code=%ld pc_mod=%.60s+%lx lr_mod=%.60s+%lx\n",
        (unsigned)pid, (unsigned)tid, nr, code, pmod ? pmod : "skip", poff,
        lmod ? lmod : "skip", loff);
    for (char *start = frames, *end; (end = strchr(start, '\n')); start = end + 1) {
        *end = 0;
        LOG("FL_EXIT_FRAME pid=%d tid=%d unw=%d %s\n", pid, tid, unwound, start);
    }
}
// Preserve module offsets before a synchronous abort consumes the stack.
static void trace_self_abort(int tid, const zx_restricted_state_t *state) {
    static atomic_uint samples;
    if (atomic_fetch_add(&samples, 1) >= 2)
        return;
    char frames[2048] = {0};
    lock_guest();
    int rc = collect_frames(tid, state, frames, sizeof frames);
    LOG("FL_ABORT_SITE pid=%d tid=%d unwind=%d\n", pid, tid, rc);
    for (char *start = frames, *end; (end = strchr(start, '\n')); start = end + 1) {
        *end = 0;
        LOG("FL_ABORT_FRAME pid=%d tid=%d %s\n", pid, tid, start);
    }
    unlock_guest();
}
// Called with the guest gate held. Report module basenames and offsets only.
static void trace_package_site(int tid, const zx_restricted_state_t *state, const char *topic) {
    static unsigned opened, hints, spawn;
    int spawning = topic && !strcmp(topic, "spawn empty");
    unsigned *counter = spawning ? &spawn : topic ? &hints : &opened;
    if (*counter >= 12)
        return;
    unsigned sample = ++*counter;
    char frames[2048] = {0};
    int rc = collect_frames(tid, state, frames, sizeof frames);
    if (spawning)
        LOG("FL_SPAWN_SITE pid=%d tid=%d sample=%u rc=%d\n", pid, tid, sample, rc);
    else if (topic)
        LOG("FL_BMS_SITE pid=%d tid=%d sample=%u rc=%d topic=%s\n", pid, tid, sample, rc, topic);
    else
        LOG("FL_SCENE_OPEN pid=%d tid=%d sample=%u rc=%d\n", pid, tid, sample, rc);
    for (char *frame_text = frames, *end; (end = strchr(frame_text, '\n')); frame_text = end + 1) {
        *end = 0;
        LOG("FL_%s_FRAME pid=%d sample=%u %s\n", spawning ? "SPAWN" : topic ? "BMS" : "SCENE", pid, sample, frame_text);
    }
}

static void trace_scene_open(long fd, int tid, const zx_restricted_state_t *state) {
    const char *topic = take_bms_topic();
    if ((fd < 3 && !topic) || strcmp(guest_domain(), "u:r:foundation:s0"))
        return;
    lock_guest();
    const struct file *file = fd >= 3 ? by_fd(fd) : NULL;
    if (topic || (file && file->path &&
                  !strcmp(file->path, "/system/app/SceneBoard/SceneBoard.hap")))
        trace_package_site(tid, state, topic);
    unlock_guest();
}
static uintptr_t ioctl_limit(uintptr_t sp) {
    lock_guest();
    uintptr_t high = trace_limit(sp);
    unlock_guest();
    return high;
}
static const char *ioctl_module(uintptr_t pc, uintptr_t *offset, uintptr_t *start, uintptr_t *end) {
    lock_guest();
    const char *name = guest_module(pc, offset, start, end);
    unlock_guest();
    return name;
}
static int live_tid(unsigned target);
#include "seccomp.inc"
#include "actv-fpu.inc"
// Lock order is gate then signal_exit_lock. A direct SIGKILL receiver
// takes only the latter until it has replied to the supervisor.
#include <pthread.h>
static pthread_mutex_t signal_exit_lock = PTHREAD_MUTEX_INITIALIZER;
#include "prelink.inc"
#ifdef FL_CORE_IMAGES
static int cg_setaffinity(unsigned target, unsigned long mask);
#endif
static int sched_apply_profile(unsigned slot, int zprio);
#include "identity.inc"
#include "pidns.inc"
#include "statx.inc"
const char *exe_path = "/bin/init_early";
static char strings[64][512] = {"/init"};
static unsigned argc = 1, total = 1;
#include "storage-client.inc"
const struct file *guest_exec_at(int dirfd, const char *name, int follow, char out[512]);
static int capture(uintptr_t ptr) {
    if (!ptr)
        return 0;
    while (total < 64) {
        uintptr_t arg;
        if (__arch_copy_from_user(&arg, (void *)ptr, sizeof arg))
            return -14;
        if (!arg)
            return 0;
        int rc = getpath(strings[total], arg);
        if (rc)
            return rc;
        ++total;
        ptr += sizeof arg;
    }
    return -7;
}
#ifdef FL_CORE_IMAGES
#include "guest-qos.h"
#include "pressure.h"
unsigned guest_pressure[MC_LEVELS];
unsigned guest_qos_profiles[FL_QOS_PROFILES];
static struct fl_qos_task guest_qos_tasks[FL_THREAD_SLOTS];
#endif
void fl_dying_sys_dump(unsigned sig, int sender) __attribute__((weak));
static void bbox_trace_probe(unsigned slot, unsigned tid, const char *source);
#define FL_BBOX_SIGNAL_PROBE
#include "threads.inc"
#undef FL_BBOX_SIGNAL_PROBE
#include "fb32-futex.inc"
#include "pidfd.inc"
#include "block-guest.inc"
#include "signal-fault.inc"
#include "frame-check.inc"
#include "foundation-watch.inc"
#include "push-watch.inc"
#ifdef FL_CORE_IMAGES
#include "player-watch.inc"
#include "codec-watch.inc"
#endif
#include "../display/vdi-release.h"
void fl_syscap_failure(unsigned tid) {
    unsigned slot = fl_thread_slot(tid, pid);
    if (!slot || slot >= FL_THREAD_SLOTS || !watch_regs[slot].valid || watch_regs[slot].tid != tid)
        return;
    uintptr_t sp = watch_regs[slot].sp, fp = watch_regs[slot].fp;
    uintptr_t end = guest_private_stack_limit(sp);
    if (!end)
        end = sp + guest_stack_left(sp);
    for (unsigned depth = 0; depth < 32 && !(fp & 15); ++depth) {
        uintptr_t next, lr, off, lo, hi;
        if (watch_word_at(fp, &next, sp, end) || watch_word_at(fp + 8, &lr, sp, end) || next <= fp)
            break;
        lr &= 0xffffffffffffUL;
        if (next == fp + 0x100 && (lr & 4095) == 0x950 && fp - sp >= 0x60 && next < end && end - next >= 16) {
            const char *name = trace_module(lr, &off, &lo, &hi);
            uintptr_t file, line, caller;
            char key[100];
            if (name && !strcmp(name, "libbegetutil.z.so") && off == 0xf950 &&
                !watch_word_at(fp - 0x60, &file, sp, end) && file == lr - 0xf950 + 0xa68a &&
                !watch_word_at(fp - 0x58, &line, sp, end) && (unsigned)line == 52 &&
                !watch_word_at(next + 8, &caller, sp, end) &&
                !__arch_copy_from_user(key, (const void *)(next - 0x70), sizeof key) &&
                memchr(key, 0, sizeof key) && !strncmp(key, "const.SystemCapability.", 23) &&
                strspn(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") == strlen(key)) {
                off = 0;
                name = trace_module(caller & 0xffffffffffffUL, &off, &lo, &hi);
                LOG("FL_SYSCAP pid=%d tid=%u key=%s caller=%.64s+%lx result=nonzero\n",
                    pid, tid, key, name ? name : "unknown", off);
                return;
            }
        }
        fp = next;
    }
    LOG("FL_SYSCAP pid=%d tid=%u frame=unmatched\n", pid, tid);
}
#include "membarrier.inc"
#ifdef FL_FORK_HOLD_PEERS
#include "fork-hold.inc"
#else
static int fork_hold_peers(void) { return 0; }
static void fork_release_peers(void) {}
#endif
#include "bbox-stack.inc"
// Preserve the earliest readable values. Threads can continue in restricted
// mode while the faulting supervisor waits for gate. A peer PC denotes its
// last restricted exit, never a sampled instruction in a running guest.
struct fault_sample {
    uint64_t stack[16], head[4], arena;
    uintptr_t object, table;
    uint32_t lock;
    int stack_rc, head_rc, lock_rc, arena_rc;
    unsigned peers, live_peers, running_peers, unlink;
    struct { unsigned slot, running; uintptr_t pc; } peer[32];
};
static void sample_fault(struct fault_sample *s, const zx_restricted_state_t *st,
                         const struct restricted_epoch *self, uintptr_t ld) {
    *s = (struct fault_sample){.lock_rc = -1, .arena_rc = -1};
    s->stack_rc = __arch_copy_from_user(s->stack, (void *)st->sp, sizeof s->stack);
    if (ld)
        s->lock_rc = __arch_copy_from_user(&s->lock, (void *)(ld + 0x4f81f8), sizeof s->lock);
    // This ROM's free path loads the extent word at [x21] and the arena
    // pointer at [ld+0x21b6c0 + 8*(word & 4095)] before trylock.
    int extent = ld && st->x[30] == ld + 0xbb488 &&
                 (st->pc == ld + 0x1e8078 || (st->pc >= ld + 0xbb488 && st->pc <= ld + 0xbb4a8));
    // This ROM's mallocng alloc_slot unlinks x10 via [x9+8] = x8
    // followed by [x8] = x9. x8 is the next link, often NULL at a trap.
    int unlink = ld && (st->pc == ld + 0x188244 || st->pc == ld + 0x18824c);
    s->object = st->x[extent ? 21 : unlink ? 10 : 8];
    s->head_rc = __arch_copy_from_user(s->head, (void *)s->object, sizeof s->head);
    if (unlink) {
        s->unlink = 1;
        s->table = st->x[22];
        s->arena_rc = __arch_copy_from_user(&s->arena, (void *)s->table, sizeof s->arena);
    } else if (extent && !s->head_rc) {
        s->table = ld + 0x21b6c0 + (s->head[0] & 4095) * 8;
        s->arena_rc = __arch_copy_from_user(&s->arena, (void *)s->table, sizeof s->arena);
    }
    for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
        struct restricted_epoch *e = restricted + i;
        if (e == self || !atomic_load_explicit(&e->thread, memory_order_relaxed))
            continue;
        unsigned running = atomic_load_explicit(&e->epoch, memory_order_relaxed) & 1;
        ++s->live_peers;
        s->running_peers += running;
        if (s->peers == 32)
            continue;
        unsigned n = s->peers++;
        s->peer[n].slot = i;
        s->peer[n].running = running;
        s->peer[n].pc = atomic_load_explicit(&e->saved_pc, memory_order_relaxed);
    }
}
// Compare the first process read, a second read under the guest gate, and
// the retained main-stack VMO. A split stack may use several child VMOs:
// only compare VMO results when its koid matches FL_TRAP_MAP for this SP.
// Neither kernel read is a sample of the faulting CPU's user-mode TLB.
static unsigned fault_word_diff(const uint64_t *a, const uint64_t *b) {
    unsigned mask = 0;
    for (unsigned i = 0; i < 16; ++i)
        if (a[i] != b[i])
            mask |= 1u << i;
    return mask;
}
static void report_fault_views(const struct fault_sample *s, const zx_restricted_state_t *st, int tid) {
    uint64_t later[16], backing[16];
    int second = __arch_copy_from_user(later, (const void *)st->sp, sizeof later);
    zx_info_vmo_t info = {0};
    int vrc = ZX_ERR_NOT_FOUND;
    if (stack_vmo && stack && st->sp - (uintptr_t)stack <= STACK_SIZE - sizeof backing) {
        vrc = zx_object_get_info(stack_vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL);
        if (!vrc)
            vrc = zx_vmo_read(stack_vmo, backing, st->sp - (uintptr_t)stack, sizeof backing);
    }
    unsigned changed = second || s->stack_rc ? 0 : fault_word_diff(s->stack, later);
    unsigned diff = second || vrc ? 0 : fault_word_diff(later, backing);
    LOG("FL_TRAP_VIEW pid=%d tid=%d first=%d second=%d changed=%x vrc=%d koid=%lu cow=%u diff=%x peers=%u running=%u\n",
        pid, tid, s->stack_rc, second, changed, vrc, (unsigned long)info.koid,
        !!(info.flags & ZX_INFO_VMO_IS_COW_CLONE), diff, s->live_peers, s->running_peers);

    // EcmaHandleScope::~EcmaHandleScope on this image. Only apply the
    // register invariants when the exact instruction sequence is present.
    static const uint32_t scope[] = {
        0xa9be7bfd, 0xa9014ff4, 0x910003fd, 0xa9402408, 0xaa0003f3, 0xf96fa114
    };
    uint32_t insn[sizeof scope / sizeof *scope];
    if (s->stack_rc || st->sp > UINTPTR_MAX - 48 || st->x[29] != st->sp ||
        st->x[0] != st->sp + 32 || st->x[19] != st->x[0] || st->pc < sizeof scope - 4 ||
        __arch_copy_from_user(insn, (const void *)(st->pc - sizeof scope + 4), sizeof insn) ||
        memcmp(scope, insn, sizeof scope))
        return;
    LOG("FL_TRAP_SCOPE pid=%d tid=%d saved_lr=%d saved_x20=%d saved_x19_scope=%d loaded_x8=%d loaded_x9=%d\n",
        pid, tid, s->stack[1] == st->x[30], s->stack[2] == st->x[20],
        s->stack[3] == s->stack[4], s->stack[4] == st->x[8], s->stack[5] == st->x[9]);
}
static void report_fault_sample(const struct fault_sample *s, int tid) {
    LOG("FL_TRAP pid=%d tid=%d stack_rc=%d mlock=%x lock_rc=%d obj=%lx head_rc=%d head=%lx %lx %lx %lx\n",
        pid, tid, s->stack_rc, s->lock, s->lock_rc, s->object, s->head_rc,
        s->head[0], s->head[1], s->head[2], s->head[3]);
    if (s->unlink)
        LOG("FL_TRAP_MALLOCNG pid=%d slot=%lx active=%lx same=%d rc=%d\n", pid, s->table,
            s->arena, s->arena_rc ? -1 : s->arena == s->object, s->arena_rc);
    else if (s->table)
        LOG("FL_TRAP_ARENA pid=%d slot=%lx arena=%lx rc=%d\n", pid, s->table, s->arena, s->arena_rc);
    for (unsigned i = 0; i < 16; i += 4)
        LOG("FL_TRAP_STACK pid=%d off=%u words=%lx %lx %lx %lx\n", pid, i * 8,
            s->stack[i], s->stack[i+1], s->stack[i+2], s->stack[i+3]);
    for (unsigned i = 0; i < s->peers; ++i)
        LOG("FL_TRAP_PEER pid=%d slot=%u running=%u last_pc=%lx\n", pid,
            s->peer[i].slot, s->peer[i].running, s->peer[i].pc);
}
void guest_memory_trap_maps(uintptr_t far, uintptr_t sp, uintptr_t object, uintptr_t arena_ptr);
void guest_vm_caller(unsigned tid, uintptr_t pc, uintptr_t lr);

// Called synchronously with the gate held, on the thread doing the actual
// AppSpawn receive or AppScheduler send. Never unwind another thread here.
void fl_appmgr_probe(unsigned tid, int launch) {
    static _Thread_local unsigned seen[2];
    if (strcmp(guest_domain(), "u:r:foundation:s0") || seen[!!launch] >= 2)
        return;
    unsigned slot = fl_thread_slot(tid, pid);
    if (!slot || slot >= FL_THREAD_SLOTS || !restricted[slot].state)
        return;
    unsigned n = ++seen[!!launch];
    char frames[1536] = {0};
    int rc = collect_frames(tid, restricted[slot].state, frames, sizeof frames);
    LOG("FL_APPMGR_CALL pid=%d tid=%u launch=%d n=%u ms=%ld rc=%d\n",
        pid, tid, launch, n, (long)(zx_clock_get_monotonic()/1000000), rc);
    for (char *p = frames, *end; (end = strchr(p, '\n')); p = end + 1) {
        *end = 0;
        if (strstr(p, " pc "))
            LOG("FL_APPMGR_FRAME tid=%u launch=%d n=%u %s\n", tid, launch, n, p);
    }
}
static int sched_apply_profile(unsigned slot, int zprio) {
    if (!slot || slot >= FL_THREAD_SLOTS)
        return -ESRCH;
    zx_handle_t profile = fl_sched_priority_profile(zprio);
    if (!profile)
        return -95;
    zx_handle_t th = atomic_load(&restricted[slot].thread);
    if (!th) {
        if (slot != current_prctl_slot())
            return -3;
        th = zx_thread_self();
    }
    int st = zx_object_set_profile(th, profile, 0);
    return st == ZX_OK ? 0 : st == ZX_ERR_ACCESS_DENIED ? -1 : -22;
}
#include "itimer.inc"
static void sample_spawn_runtime(void) {
    // Sample before acquiring the guest gate. These cumulative counters
    // still identify a pager/queue stall when the owner cannot take SVCs.
    zx_handle_t leader = atomic_load(&restricted[1].thread);
    zx_info_thread_t info;
    zx_info_task_runtime_t rt;
    if (leader && !zx_object_get_info(leader, ZX_INFO_THREAD, &info, sizeof info, NULL, NULL) &&
        !zx_object_get_info(leader, ZX_INFO_TASK_RUNTIME, &rt, sizeof rt, NULL, NULL)) {
        LOG("FL_SPAWN_RUNTIME pid=%d ms=%ld state=%u pager=%d cpu_us=%ld queue_us=%ld fault_us=%ld lock_us=%ld\n",
            pid, (long)(zx_clock_get_monotonic()/1000000), (unsigned)info.state,
            info.state == ZX_THREAD_STATE_BLOCKED_PAGER, (long)(rt.cpu_time/1000),
            (long)(rt.queue_time/1000), (long)(rt.page_fault_time/1000),
            (long)(rt.lock_contention_time/1000));
    }
}
#include "robust-list.inc"
#include "futex-pi.inc"
#include "seccomp-dispatch.inc"
#include "proc-status.inc"
#include "policy.h"
#include "proc-task.inc"
#include "usage-sample.inc"
// Only these child VMARs hold the guest program, interpreter and main stack.
// Never use the supervisor root VMAR for a guest proc mapping query.
uint32_t guest_code_region(unsigned index) {
    switch (index) {
    case 0: return robust_image;
    case 1: return robust_ld;
    case 2: return stack_region;
    default: return ZX_HANDLE_INVALID;
    }
}
static int live_tid(unsigned target) {
    return signals[fl_thread_slot(target, pid)].live;
}
#ifdef FL_CORE_IMAGES
static _Atomic uint64_t psi_thread_generation = 1;
void guest_pressure_sample(int active, unsigned process) {
    if (!tasks || !process || process >= FL_PID_LIMIT)
        return;
    unsigned nonidle = 0, stalled = 0, count = 0;
    // There is a single PSI monitor. Keep its own thread handles across
    // 10 ms samples until membership changes, then rebuild under the gate.
    // A handle cannot be recycled while this snapshot still references it.
    static zx_handle_t snapshot[FL_THREAD_SLOTS];
    static unsigned used;
    static uint64_t version;
    if (!active || version != atomic_load(&psi_thread_generation)) {
        if (used)
            zx_handle_close_many(snapshot, used);
        used = 0;
        version = 0;
        if (active) {
            // The old observation expires in pressure.inc. Never refresh
            // its timestamp if the guest currently owns the gate.
            if (!gate_trylock())
                return;
            version = atomic_load(&psi_thread_generation);
            for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
                if (!signals[i].live)
                    continue;
                zx_handle_t thread = atomic_load(&restricted[i].thread);
                if (!thread)
                    continue;
                if (zx_handle_duplicate(thread, ZX_RIGHT_SAME_RIGHTS, &snapshot[used]))
                    version = 0; // retry the missing member on the next sample
                else
                    ++used;
            }
            unlock_guest();
        }
    }
    if (active) {
        for (unsigned i = 0; i < used; ++i) {
            zx_info_thread_t info = {0};
            if (zx_object_get_info(snapshot[i], ZX_INFO_THREAD, &info, sizeof info, NULL, NULL))
                continue;
            switch (info.state) {
            case ZX_THREAD_STATE_BLOCKED_PAGER:
                ++nonidle;
                ++stalled;
                break;
            case ZX_THREAD_STATE_RUNNING:
                ++nonidle;
                break;
            case ZX_THREAD_STATE_NEW:
            case ZX_THREAD_STATE_SUSPENDED:
            case ZX_THREAD_STATE_DYING:
            case ZX_THREAD_STATE_DEAD:
            case ZX_THREAD_STATE_BLOCKED_EXCEPTION:
            case ZX_THREAD_STATE_BLOCKED_SLEEPING:
            case ZX_THREAD_STATE_BLOCKED_FUTEX:
            case ZX_THREAD_STATE_BLOCKED_PORT:
            case ZX_THREAD_STATE_BLOCKED_CHANNEL:
            case ZX_THREAD_STATE_BLOCKED_WAIT_ONE:
            case ZX_THREAD_STATE_BLOCKED_WAIT_MANY:
            case ZX_THREAD_STATE_BLOCKED_INTERRUPT:
                break;
            default:
                continue;
            }
            ++count;
        }
    }
    struct psi_task_sample *sample = &tasks->psi.task[process];
    atomic_store(&sample->nonidle, nonidle);
    atomic_store(&sample->stalled, stalled);
    atomic_store(&sample->tasks, active ? count : 0);
    atomic_store(&sample->stamp, active ? zx_clock_get_monotonic() : 0);
}
#endif
#ifdef FL_CORE_IMAGES
#include "cpu-profiles.inc"
// The destination supervisor owns both the guest gate and the live
// thread handles. Report partial group failures to the caller.
static int qos_local(unsigned cmd, struct fl_qos_data *op) {
    if (cmd == FL_QOS_LEGACY_PROC) {
        if (op->tid != (int)pid)
            return -ESRCH;
        int found = 0, err = 0;
        for (unsigned s = 1; s < FL_THREAD_SLOTS; ++s) {
            if (!signals[s].live)
                continue;
            int one = fl_qos_control(&guest_qos_tasks[s], op, guest_qos_profiles, cg_qos_apply);
            if (!err)
                err = one;
            found = 1;
        }
        return found ? err : -ESRCH;
    }
    unsigned slot = fl_thread_slot((unsigned)op->tid, pid);
    if (!slot || !signals[slot].live)
        return -ESRCH;
    return fl_qos_control(&guest_qos_tasks[slot], op, guest_qos_profiles, cg_qos_apply);
}
int guest_qos_ioctl(unsigned command, uintptr_t arg) {
    if (!arg)
        return -EFAULT;
    if (command == FL_QOS_LEGACY_TID || command == FL_QOS_LEGACY_PROC) {
        struct fl_qos_legacy_arg la;
        if (__arch_copy_from_user(&la, (void *)arg, sizeof la))
            return -EFAULT;
        struct fl_qos_data op = {0};
        int rc = fl_qos_legacy_wire(command, &la, &op);
        if (rc)
            return rc;
#ifdef FL_QOS_ROUTING
        unsigned slot = fl_thread_slot((unsigned)la.id, pid);
        if (la.id != (int)pid && (command == FL_QOS_LEGACY_PROC || !slot || !signals[slot].live))
            rc = qos_request(command, &la);
        else
#endif
            rc = qos_local(command, &op);
        static unsigned legacy_seen[2];
        unsigned ln = ++legacy_seen[rc != 0];
        if (ln <= 8 || !(ln & (ln - 1)))
            LOG("FL_QOS_LEGACY pid=%u cmd=%x id=%d value=%d rc=%d n=%u\n",
                pid, command, la.id, la.value, rc, ln);
        return rc;
    }
    unsigned size = fl_qos_size(command);
    if (!size)
        return -ENOTTY;
    struct fl_qos_data op = {0};
    if (__arch_copy_from_user(&op, (void *)arg, size))
        return -EFAULT;
    if (op.tid <= 0 || (op.op == FL_QOS_FFRT_APPLY && command != FL_QOS_EXT))
        return -EINVAL;
    unsigned slot = fl_thread_slot(op.tid, pid);
    if (!slot || !signals[slot].live)
        return -ESRCH;
    int rc = fl_qos_control(&guest_qos_tasks[slot], &op, guest_qos_profiles, cg_qos_apply);
    if (!rc && op.op == FL_QOS_GET && __arch_copy_to_user((void *)arg, &op, size))
        rc = -EFAULT;
    static unsigned seen[FL_QOS_FFRT_APPLY + 1][2];
    unsigned action = op.op <= FL_QOS_FFRT_APPLY ? op.op : 0;
    unsigned n = ++seen[action][rc != 0];
    if (n <= 2 || !(n & (n - 1)))
        LOG("FL_QOS pid=%u op=%u size=%u rc=%d samples=%u\n", pid, op.op, size, rc, n);
    return rc;
}
#endif

int main(void) {
    if (mtx_init(&gate, mtx_plain) != thrd_success)
        return 1;
    TRY(fd_table_init());
    fl_bind_signal_service(route_process_signal);
    fl_bind_memcheck_service(route_memcheck_signal);
    fl_guest_affinity_seed(pid, ~0UL);
    TRY(map_guest_files());
    return run(NULL);
}
// Own the reservation until every exit path (including a failed bind or
// a guest fault) has dropped the corresponding per-thread resources.
struct run_resources {
    struct start *pending;
    int tid, bound;
    uintptr_t clear, addr;
    zx_handle_t vmo;
};
static void finish_run(struct run_resources *r) {
    if (r->bound) {
        lock_guest();
        unsigned slot = fl_thread_slot(r->tid, pid);
        boundaries[slot] = (struct boundary){0};
        watch_regs[slot] = (struct watch_regs){0};
        bbox_trace_bind(&restricted[slot], NULL);
        block_depart();
        proc_task_depart(r->tid);
        binder_thread_exit();
        unlock_guest();
    }
    if (r->tid) {
        signal_thread(r->tid, 0, 0);
#ifdef FL_CORE_IMAGES
        atomic_fetch_add(&psi_thread_generation, 1);
#endif
        int zero = 0;
        uintptr_t clear = r->clear ? r->clear : (r->tid == pid ? fork_clear_tid : 0);
        if (clear) {
            // Keep the clear and shared-key lookup on the same guest mapping.
            lock_guest();
            if (!__arch_copy_to_user((void *)clear, &zero, 4))
                zircon_guest_wake(clear, 1, UINT32_MAX);
            unlock_guest();
        }
        if (r->tid == pid)
            fork_clear_tid = 0;
    }
    if (r->addr)
        zx_vmar_unmap(zx_vmar_root_self(), r->addr, 4096);
    if (r->vmo)
        zx_handle_close(r->vmo);
    free(r->pending);
    mount_ns_adopt(NULL);
    if (!current_filter && r->tid >= FIRST_TID)
        filter_cancel_clone(r->tid);
    filter_leave(NULL);
    release_tid(r->tid);
}
struct fl_sc_ring_slot {
    _Atomic long nr, t0, t1, rc;
    _Atomic int done;
};
static struct fl_sc_ring_slot fl_sc_ring[32];
static _Atomic unsigned fl_sc_ring_next;
static _Atomic long fl_eg_in_ms, fl_eg_out_ms, fl_fork_rst_ms;
static _Atomic int fl_eg_reason;

void fl_dying_sys_dump(unsigned sig, int sender) {
    if (sig != 9 || sender <= 0 || sender == (int)pid)
        return;
    unsigned next = atomic_load_explicit(&fl_sc_ring_next, memory_order_relaxed);
    if (!next)
        return;
    long now_ms = zx_clock_get_monotonic() / 1000000;
    long rst_ms = atomic_load_explicit(&fl_fork_rst_ms, memory_order_relaxed);
    char line[1024];
    int w = snprintf(line, sizeof line,
                     "FL_DYING_SYS pid=%d sender=%d n=%u now=%ld rst=%ld eg=%ld->%ld er=%d\n",
                     pid, sender, next > 32 ? 32 : next, now_ms, rst_ms,
                     atomic_load_explicit(&fl_eg_in_ms, memory_order_relaxed),
                     atomic_load_explicit(&fl_eg_out_ms, memory_order_relaxed),
                     atomic_load_explicit(&fl_eg_reason, memory_order_relaxed));
    if (w > 0)
        zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
    unsigned start = next > 32 ? next - 32 : 0;
    for (unsigned half = 0; half < 2; ++half) {
        size_t pos = 0;
        int h = snprintf(line, sizeof line, "FL_DYING_SC %u", half);
        if (h > 0)
            pos = (size_t)h;
        unsigned end = start + half * 16 + 16 <= next ? start + half * 16 + 16 : next;
        for (unsigned k = start + half * 16; k < end && pos < sizeof line - 64; ++k) {
            unsigned s = k & 31;
            long nr = atomic_load_explicit(&fl_sc_ring[s].nr, memory_order_relaxed);
            long t0 = atomic_load_explicit(&fl_sc_ring[s].t0, memory_order_relaxed);
            long t1 = atomic_load_explicit(&fl_sc_ring[s].t1, memory_order_relaxed);
            long rc = atomic_load_explicit(&fl_sc_ring[s].rc, memory_order_relaxed);
            int done = atomic_load_explicit(&fl_sc_ring[s].done, memory_order_relaxed);
            int n = snprintf(line + pos, sizeof line - pos, " %ld@%ld->%ld:%ld%s",
                             nr, t0, done ? t1 : -1L, done ? rc : 0L, done ? "" : "!");
            if (n < 0)
                break;
            pos += (size_t)n < sizeof line - pos ? (size_t)n : sizeof line - pos - 1;
        }
        line[pos++] = '\n';
        zx_debug_write(line, pos);
    }
}


// ZX_INFO_TASK_STATS walks a whole address space. A full sweep can take
// several seconds under memory pressure. Pace these queries independently
// of the six-second liveness tick and never repeat them in observe().
#include "lmk.inc"
#include "exception-channel.inc"
static int procsum_watch(void *unused) {
    (void)unused;
    int cursor = 1;
    for (;;) {
        zx_nanosleep(zx_clock_get_monotonic() + 15000000000LL);
        zx_time_t start = zx_clock_get_monotonic(), peak = 0;
        unsigned n = 0, tp[5] = {0};
        uint64_t sum = 0, tv[5] = {0}, hsum = 0;
        // A single task stats query can walk page tables for over a second.
        // Resume at the next PID on the next tick, never count a slice as a total.
        int first = cursor;
        zx_time_t spent = 0;
        for (int i = next_child(first); i < FL_PID_LIMIT; i = next_child(i + 1)) {
            if (spent >= 100000000)
                break;
            cursor = i + 1;
            // Pin a stable object across reap and possible PID reuse.
            lock_guest();
            unsigned generation = fl_session_generation(i);
            zx_handle_t h, source = atomic_load(&children[i]);
            int copied = source && !zx_handle_duplicate(source, ZX_RIGHT_SAME_RIGHTS, &h);
            unlock_guest();
            if (!copied)
                continue;
            zx_time_t before = zx_clock_get_monotonic();
            zx_info_task_stats_t ts;
            zx_info_process_handle_stats_t stats;
            int rc = zx_object_get_info(h, ZX_INFO_TASK_STATS, &ts, sizeof ts, NULL, NULL);
            if (!rc && !zx_object_get_info(h, ZX_INFO_PROCESS_HANDLE_STATS, &stats, sizeof stats,
                                           NULL, NULL) && fl_session_generation(i) == generation) {
                size_t total = 0;
                for (unsigned type = 0; type < ZX_OBJ_TYPE_UPPER_BOUND; ++type)
                    total += stats.handle_count[type];
                hsum += total;
                LOG("FL_RESOURCES t=%u pid=%d private=%zu scaled_shared=%zu handles=%zu "
                    "vmo=%u chn=%u thr=%u proc=%u port=%u epair=%u evt=%u sock=%u vmr=%u\n",
                    (unsigned)(before / 1000000000), i, ts.mem_private_bytes,
                    ts.mem_scaled_shared_bytes, total,
                    stats.handle_count[ZX_OBJ_TYPE_VMO],
                    stats.handle_count[ZX_OBJ_TYPE_CHANNEL],
                    stats.handle_count[ZX_OBJ_TYPE_THREAD],
                    stats.handle_count[ZX_OBJ_TYPE_PROCESS],
                    stats.handle_count[ZX_OBJ_TYPE_PORT],
                    stats.handle_count[ZX_OBJ_TYPE_EVENTPAIR],
                    stats.handle_count[ZX_OBJ_TYPE_EVENT],
                    stats.handle_count[ZX_OBJ_TYPE_SOCKET],
                    stats.handle_count[ZX_OBJ_TYPE_VMAR]);
            }
            zx_handle_close(h);
            zx_time_t cost = zx_clock_get_monotonic() - before;
            spent += cost;
            if (cost > peak)
                peak = cost;
            // Keep the observer duty cycle below 20% without sleeping under
            // any guest lock or delaying a handle's last close.
            zx_nanosleep(zx_clock_get_monotonic() + (cost > 750000 ? cost * 4 : 3000000));
            if (rc || fl_session_generation(i) != generation)
                continue;
            sum += ts.mem_private_bytes;
            ++n;
            for (unsigned k = 0; k < 5; ++k) {
                if (ts.mem_private_bytes > tv[k]) {
                    for (unsigned j = 4; j > k; --j) {
                        tv[j] = tv[j - 1];
                        tp[j] = tp[j - 1];
                    }
                    tv[k] = ts.mem_private_bytes;
                    tp[k] = i;
                    break;
                }
            }
        }
        int more = cursor < FL_PID_LIMIT && next_child(cursor) < FL_PID_LIMIT;
        if (!more)
            cursor = 1;
        zx_time_t end = zx_clock_get_monotonic();
#ifdef FL_QOS_ROUTING
        sample_runner_handles(end);
        unsigned active = 0, sampled = 0, sec = end / 1000000000LL;
        uint64_t all = 0;
        hsum = 0;
        if (tasks) {
            for (int i = 1; i < FL_PID_LIMIT; ++i) {
                if (!(unsigned)tasks->owner[i] || tasks->proc[i].zombie)
                    continue;
                ++active;
                uint64_t snap = tasks->proc[i].handles;
                if (!snap || (snap >> 32) != fl_session_generation(i) ||
                    ((sec - (unsigned)(snap >> 18)) & 16383u) > 20)
                    continue;
                all += snap & ((1u << 18) - 1);
                if (atomic_load(&children[i]))
                    hsum += snap & ((1u << 18) - 1);
                ++sampled;
            }
        }
        LOG("FL_HANDLE_SUM t_ms=%ld sum=%llu active=%u sampled=%u missing=%u direct=%llu\n",
            (long)(end / 1000000), (unsigned long long)all, active, sampled,
            active - sampled, (unsigned long long)hsum);
#else
        LOG("FL_HANDLE_SUM%s t_ms=%ld sum=%llu\n", first != 1 || more ? "_PARTIAL" : "", (long)(end / 1000000), (unsigned long long)hsum);
#endif
        LOG("FL_PROCSUM%s t_ms=%ld n=%u sum_mib=%lu top=%lu,%lu,%lu,%lu,%lu tpids=%u,%u,%u,%u,%u elapsed_ms=%ld peak_us=%ld\n",
            first != 1 || more ? "_PARTIAL" : "", (long)(end / 1000000), n, (unsigned long)(sum >> 20),
            (unsigned long)(tv[0] >> 20), (unsigned long)(tv[1] >> 20), (unsigned long)(tv[2] >> 20),
            (unsigned long)(tv[3] >> 20), (unsigned long)(tv[4] >> 20),
            tp[0], tp[1], tp[2], tp[3], tp[4], (long)((end - start) / 1000000), (long)(peak / 1000));
    }
    return 0;
}
static int run(void *arg) {
    struct start *start = arg;
    struct run_resources resources __attribute__((cleanup(finish_run))) = {.pending = start};
    if (start) {
        resources.tid = start->tid;
        resources.clear = start->clear;
        current_clear_tid = resources.clear;
        mount_ns_adopt(start->view);
    }
    TRY(filter_enter(start ? start->tid : pid));
    struct image init, ld;
    struct simd fp = {0};
    int tid = pid;
    gate_thread_tid = (unsigned)tid;
    lmk_ensure_thread();
    exc_on_thread_start();

    TRY(zx_restricted_bind_state(0, &resources.vmo));
    TRY(zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0,
                    resources.vmo, 0, 4096, &resources.addr));
    zx_restricted_state_t *state = (void *)resources.addr;
    const struct file *prog = lookup("/init");
    char execfn[512] = "/init";
    char interp_path[512] = "";
    int stage = 0;
    int64_t fork_t0 = 0, fork_m[8] = {0};
    unsigned sc_slot = 0;
    static int exec_completed;
    if (arg) {
        struct start *s = arg;

        init = s->init;
        ld = s->ld;
        *state = s->regs;
        fp = s->fp;
        tid = s->tid;
        gate_thread_tid = (unsigned)tid;
        blocked = s->mask;
        TRY(native_inherit(s->token, s->first, 0));
        free(s);
        resources.pending = NULL;
        stage = 2;
        goto resume;
    }
#ifdef FL_IZIRCONEE
    extern int fl_iz_bind(void);
    TRY(fl_iz_bind());
#elif defined(FL_TEE_SIM)
    TRY(fl_tee_sim_start());
#endif
#ifdef FL_CORE_IMAGES
    for (unsigned i = 1; i < CG_CPU_MASKS; ++i)
        guest_masks[i] = zx_take_startup_handle(PA_HND(PA_USER0, CG_CPU_BASE + i));
    for (unsigned i = 0; i < MC_LEVELS; ++i)
        guest_pressure[i] = zx_take_startup_handle(PA_HND(PA_USER0, MC_HANDLE_BASE + i));
    for (unsigned i = 0; i < FL_QOS_PROFILES; ++i) {
        guest_qos_profiles[i] = zx_take_startup_handle(PA_HND(PA_USER0, FL_QOS_HANDLE_BASE + i));
        if (!guest_qos_profiles[i])
            return 1;
    }
#endif
    for (unsigned i = 0; i < FL_SCHED_PROFILES; ++i)
        fl_sched_adopt_profile(i, zx_take_startup_handle(PA_HND(PA_USER0, FL_SCHED_PROFILE_HANDLE_BASE + i)));
#ifdef FL_TRACE_PORT_ENABLED
    atomic_store(&fl_trace_writer, zx_take_startup_handle(PA_HND(PA_USER0, FL_TRACE_SLOT)));
#endif
    runner_vmo = zx_take_startup_handle(PA_USER0);
    fl_kmsg_vmo_handle = zx_take_startup_handle(PA_HND(PA_USER0, FL_KMSG_VMO_SLOT));
    fl_kmsg_event_handle = zx_take_startup_handle(PA_HND(PA_USER0, FL_KMSG_EVENT_SLOT));
    if (fl_kmsg_vmo_handle) {
        uintptr_t kmsg_addr = 0;
        if (!zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0,
                         fl_kmsg_vmo_handle, 0, sizeof(struct fl_kmsg_ring), &kmsg_addr))
            fl_kmsg_ring_map = (struct fl_kmsg_ring *)kmsg_addr;
    }
    next_vdso = zx_take_startup_handle(PA_USER1);
    zx_handle_t snap = zx_take_startup_handle(PA_USER2);
    fl_console_init(!snap);
    if (!snap)
        hub_set_inet_control(zx_take_startup_handle(PA_HND(PA_USER0, 50)));
    if (!snap) {
        TRY(guest_graphics_profile());
        int64_t real, mono;
        TRY(fl_rtc_sample(&real, &mono));
        LOG("FL_RTC epoch=%ld\n", (long)((real - mono) / 1000000000));
    }
    if (snap) {
        switch_root();
        hub_attach(zx_take_startup_handle(PA_HND(PA_USER2, 5)));
        TRY(restore_guest(snap, &init, &ld, state, &fp));
        fork_t0 = zx_clock_get_monotonic();
        fork_m[0] = fork_t0;
        atomic_store_explicit(&fl_fork_rst_ms, fork_t0 / 1000000, memory_order_relaxed);
        tid = pid;
        if (fl_session_parent() == 1)
            inherit_console();
        stage = 1;
        goto resume;
    }
#ifdef FL_CORE_IMAGES
    struct core_images images;
    TRY(receive_core_images(&images));
#endif
    TRY(debug_pseudo_start());
    TRY(oom_attach(0));
    TRY(fl_session_start(pid, session_id, pgid, 0));
    fl_bbox_tick();
    hub = hub_start();
    if (!hub)
        return 1;
    if (pid == 1) {
        int mrc = boot_mount_metadata();
        LOG("FL_METADATA_BOOT rc=%d\n", mrc);
        int bprc = bpf_mount_bpffs_flags("/sys/fs/bpf", 4UL, NULL);
        char bmsg[96];
        int bw = snprintf(bmsg, sizeof bmsg, "FL_BPFFS_BOOT target=/sys/fs/bpf rc=%d\n", bprc);
        if (bw > 0)
            zx_debug_write(bmsg, (size_t)bw < sizeof bmsg ? (size_t)bw : sizeof bmsg - 1);
    }
    fb_listen();
    thrd_t watcher;
    if (thrd_create(&watcher, observe, NULL) != thrd_success)
        return 1;
    thrd_detach(watcher);
    if (pid == 1) {
        thrd_t pw;
        if (thrd_create(&pw, procsum_watch, NULL) == thrd_success)
            thrd_detach(pw);
    }
    TRY(new_stack());
restart:
    fork_template_reset();
    if (!prog || stage > 5)
        return 1;
    if (stage)
        exe_path = !strcmp(prog->path, "/bin/init") ? "/system/bin/init" : prog->path;
    if (stage)
        prelink_exec();
    if (stage && guest_workspace_attach())
        return 1;
    const struct file *interp = interp_path[0] ? guest_exec_lookup(interp_path) : NULL;
    if (!interp)
        interp = guest_exec_lookup(stage ? "/system/lib/ld-musl-aarch64.so.1" : "/lib/ld-musl-aarch64.so.1");
    if (!interp)
        return 1;
#ifdef FL_CORE_IMAGES
    if (pid == 1) {
        if (stage > 1 || strcmp(execfn, stage ? "/bin/init" : "/init"))
            return 1;
        TRY(load_core_image(&images, stage * 2, prog, &init));
        TRY(load_core_image(&images, stage * 2 + 1, interp, &ld));
        LOG("FL_CORE_ELF stage=%d exe=%s bytes=%zu interp_bytes=%zu\n", stage, execfn,
            prog->size, interp->size);
    } else
#endif
    {
        TRY(load_at(prog, &init, 0, prelink_producer ? &prelink_loader : NULL));
        // fs/binfmt_elf.c: a standalone ET_DYN (including an explicit
        // exec of ld-musl) starts at its own entry with AT_BASE == 0.
        // load() has validated the program header bounds.
        const Elf64_Ehdr *eh = (const void *)prog->data;
        const Elf64_Phdr *ph = (const void *)((const unsigned char *)prog->data + eh->e_phoff);
        unsigned i = 0;
        while (i < init.phnum && ph[i].p_type != PT_INTERP)
            ++i;
        if (i < init.phnum) {
            TRY(load_at(interp, &ld, prelink_ld, &prelink_loader));
        } else {
            // Fork snapshots require an interpreter VMAR. Keep an
            // empty interpreter VMAR without mapping a second copy of musl.
            uintptr_t unused;
            ld = (struct image){.entry = init.entry};
            TRY(zx_vmar_allocate(zx_vmar_root_self(), CAN, 0, 4096, &ld.region, &unused));
        }
    }
    release_window(&prelink_loader);
    // Each exec starts with a fresh zero-filled stack.
    memset(state, 0, sizeof *state);
    memset(&fp, 0, sizeof fp);
    unsigned char *random = stack + STACK_SIZE - 544;
    zx_cprng_draw(random, 16);
    char *name = (char *)random + 16;
    strcpy(name, execfn);
    uint32_t isa = 0;
    int isa_rc = zx_system_get_features(ZX_FEATURE_KIND_CPU, &isa);
    struct fl_arm64_caps caps = fl_arm64_hwcap(isa_rc ? 0 : isa);
    if (pid == 1)
        LOG("FL_HWCAP rc=%d isa=%x hwcap=%x hwcap2=%x\n", isa_rc, isa, caps.hwcap, caps.hwcap2);
    uintptr_t aux[] = {AT_PHDR,   init.phdr,
                       AT_PHENT,  sizeof(Elf64_Phdr),
                       AT_PHNUM,  init.phnum,
                       AT_BASE,   prelink_producer ? init.base : ld.base,
                       AT_ENTRY,  init.entry,
                       AT_PAGESZ, 4096,
                       AT_HWCAP,  caps.hwcap,
                       AT_HWCAP2, caps.hwcap2,
                       AT_UID,    cred.ruid,
                       AT_EUID,   cred.uid,
                       AT_GID,    cred.rgid,
                       AT_EGID,   cred.gid,
                       AT_SECURE, cred.ruid != cred.uid || cred.rgid != cred.gid,
                       AT_RANDOM, (uintptr_t)random,
                       AT_EXECFN, (uintptr_t)name,
                       AT_CLKTCK, 100,
                       // musl's cache writer retains the preceding AT_BASE
                       // value when key 33 is absent. No guest Linux vDSO.
                       AT_SYSINFO_EHDR, 0,
                       AT_NULL,   0};
    uintptr_t args[128] = {argc};
    storage_load.client = NULL;
    storage_load.text = 0;
    if (!strcmp(exe_path, STORAGE_DAEMON_PATH)) {
        storage_load.client = storage_client(prog, interp, guest_domain(),
            !cred.uid && !cred.gid && !cred.ruid && !cred.rgid);
        int added = storage_load.client && storage_add_env(strings, argc, &total,
            sizeof strings / sizeof strings[0]);
        LOG("FL_STORAGE_CLIENT pid=%d matched=%d preload=%d\n", pid, !!storage_load.client, added);
    }
    _Static_assert(3 + sizeof strings / sizeof strings[0] + sizeof aux / sizeof aux[0] <=
                   sizeof args / sizeof args[0], "argc, argv, envp and auxv must fit");
    unsigned count = 1;
    char *cursor = (char *)stack + ARG_OFFSET;
    for (unsigned i = 0; i <= total; i++) {
        if (i == argc) {
            argv_bytes = cursor - (char *)stack - ARG_OFFSET;
            args[count++] = 0;
        }
        if (i == total)
            break;
        char *str = cursor;
        cursor += strlen(strings[i]) + 1;
        strcpy(str, strings[i]);
        args[count++] = (uintptr_t)str;
    }
    args[count++] = 0;
    memcpy(args + count, aux, sizeof aux);
    state->sp = (uintptr_t)random - 65536;
    memcpy((void *)state->sp, args, sizeof args);
    state->pc = ld.entry;
    const char *base_name = strrchr(exe_path, '/') + 1;
    TRY(zx_object_set_property(zx_process_self(), ZX_PROP_NAME, base_name, strlen(base_name)));
    LOG("FL_LOADED pid=%d exe=%s init=%lx ld=%lx\n", pid, exe_path, init.base, ld.base);
resume:;
    if (fork_t0) fork_m[1] = zx_clock_get_monotonic();
    guest_cgroup_set_handle_provider(cgroup_handle_provider);
#ifdef FL_CORE_IMAGES
    {
        int rc = guest_pressure_start(pid);
        if (rc && pid == 1)
            LOG("FL_PSI start rc=%d\n", rc);
    }
#endif
    param_ws_guard_region(ld.region);
    if (!arg)
        guest_robust_images(init.region, ld.region);
    const char *trace_src = exe_path ? exe_path : "?";
    const char *trace_bn = strrchr(trace_src, '/');
    snprintf(trace_app_name, sizeof trace_app_name, "%s", trace_bn ? trace_bn + 1 : trace_src);
    atomic_store_explicit(&trace_app, init.base, memory_order_release);
    atomic_store_explicit(&trace_ld, ld.base ? ld.base : init.base, memory_order_relaxed);
    TRY(zircon_linux_bind(pid, tid));
    // Linux schedule_tail writes only into the child's restored mm. As
    // with put_user there, an inaccessible destination cannot undo fork.
    if (fork_t0 && fork_set_tid) {
        int local_tid = fl_pidns_inner(pid);
        (void)__arch_copy_to_user((void *)fork_set_tid, &local_tid, sizeof local_tid);
        fork_set_tid = 0;
    }
    fl_mlock_bind(&locked);
    reader_tid = tid;
    resources.tid = tid;
    resources.bound = 1;
    struct restricted_epoch *epoch = restricted + fl_thread_slot(tid, pid);
    if (fork_t0) fork_m[2] = zx_clock_get_monotonic();
    lock_guest();
    if (fork_t0) fork_m[3] = zx_clock_get_monotonic();
    if (!proc_started[epoch - restricted])
        proc_started[epoch - restricted] = zx_clock_get_monotonic();
    bbox_trace_bind(epoch, state);
    epoch->thread = zx_thread_self();
    proc_comm_bind(epoch - restricted, epoch->thread);
#ifdef FL_CORE_IMAGES
    // Register the real executing thread, including the leader after fork.
    struct fl_qos_task *qos = &guest_qos_tasks[epoch - restricted];
    if (!qos->cref) {
        qos->cref = liblinux_pal_thread_sched_cref();
        qos->thread = epoch->thread;
        int placement = cg_thread_start(epoch - restricted);
        if (placement) {
            static unsigned placement_warn;
            if (placement_warn++ < 8)
                LOG("FL_CPU_PLACEMENT pid=%d rc=%d\n", pid, placement);
        }
    }
#endif
    unlock_guest();
    if (fork_t0) fork_m[4] = zx_clock_get_monotonic();
    signal_thread(tid, blocked, 1);
#ifdef FL_CORE_IMAGES
    atomic_fetch_add(&psi_thread_generation, 1);
#endif
    if (!arg) {
        lock_guest();
        proc_publish(1);
        unlock_guest();
        if (fork_t0) fork_m[7] = zx_clock_get_monotonic();
    }
    if (!arg && signal_receiver) {
        thrd_t receiver;
        if (thrd_create(&receiver, signal_server, (void *)(uintptr_t)signal_receiver) != thrd_success)
            return 1;
        signal_receiver = 0;
        thrd_detach(receiver);
    }
    if (fork_t0) fork_m[5] = zx_clock_get_monotonic();
    struct boundary *sample = NULL;
    int watch_bbox = bbox_trace_enabled();
    int watch_push = !strcmp(guest_domain(), "u:r:push_manager_service:s0");
    int trace_detector = !strcmp(exe_path, "/system/bin/bootdetector");
    if (trace_detector)
        sample_spawn_runtime();
    int web_launcher = !strcmp(exe_path, "/system/bin/nwebspawn");
    int spawn_image = !strcmp(exe_path, "/system/bin/appspawn");
    int trace_spawn = spawn_image && !strcmp(guest_domain(), "u:r:appspawn:s0");
    // Accumulate short loader calls on the AppSpawn leader as well as slow
    // outliers. The parent is in wait4 throughout the prelink child's work.
    // Wall times include descheduling. Keep these counters local to this run.
    struct {
        long entered, guest, svc, open, read, close, stat, mmap, unmap, protect, prctl, wait;
        long map_gate, map_anon, map_write, map_read, map_peak;
        long map_reserve, map_fixed, read_small, read_bulk;
        uint64_t bytes_read, bytes_reserve, bytes_fixed;
        unsigned maps;
    } preload = {0};
    int trace_leader = trace_spawn && tid == pid;
    int render_io = !strcmp(guest_domain(), "u:r:render_service:s0");
    int watch_mode = web_launcher && pidns_root ? 4 :
                     !strcmp(guest_domain(), "u:r:distributeddata:s0") ? 3 :
                     (render_io || !strcmp(guest_domain(), "u:r:multimodalinput:s0")) ? 2 : trace_spawn;
    // Only the fork leader until a four-byte write after unshare. Accumulate
    // across short calls too. Wall times include scheduling, CPU/ready do not
    // count sleeping. No guest pointers, path contents or fd numbers logged.
    int spawn_phase = trace_leader && fork_t0 ? 1 : 0;
    struct liblinux_tcb_time spawn_before = {0};
    int spawn_clock = spawn_phase && !liblinux_pal_get_task_sched_time(&spawn_before);
    long phase_start = zx_clock_get_monotonic();
    long phase_guest = 0, phase_svc = 0, phase_fs = 0, phase_peak = 0, peak_nr = -1;
    unsigned phase_calls = 0, phase_mounts = 0;
    int watch_install = !strcmp(guest_domain(), "u:r:huks_service:s0") ||
                        !strcmp(guest_domain(), "u:r:installs:s0") ||
                        !strcmp(guest_domain(), "u:r:accountmgr:s0");
    if (!arg && watch_install) {
        thrd_t observer;
        if (thrd_create(&observer, sample_watch_stacks, NULL) == thrd_success)
            thrd_detach(observer);
    }
    int track_boundaries = !strcmp(guest_domain(), "u:r:foundation:s0") ||
                           !strcmp(exe_path, "/system/bin/sdc");
    if (track_boundaries) {
        unsigned slot = fl_thread_slot(tid, pid);
        if (slot && slot < FL_THREAD_SLOTS)
            sample = &boundaries[slot];
        if (!arg && (!strcmp(exe_path, "/system/bin/sa_main") || !strcmp(exe_path, "/system/bin/sdc"))) {
            thrd_t observer;
            if (thrd_create(&observer, sample_foundation, NULL) == thrd_success)
                thrd_detach(observer);
        }
    }
    struct history {
        long nr, a, b, c, d, rc;
        uintptr_t pc, lr, fp, sp;
    } history[32] = {0};
    struct frame_reference frame_ref = {0};
    // Fork and worker threads may already have an initialized loader.
    frame_baseline(&frame_ref, ld.base);
    int rejected = 0;
    unsigned flag_samples = 0;
    for (unsigned long i = 0;; i++) {
        gate_boundary = 0;
        int delivered = deliver_signal(tid, state, &fp, init, ld);
        if (delivered < 0) {
            LOG("FL_SIGNAL_FRAME pid=%d tid=%d rc=%d\n", pid, tid, delivered);
            terminate_guest(11);
        }
        fl_dac_leave();
        fl_caps_reset_guest();
        if (fork_t0 && !fork_m[6]) {
            fork_m[6] = zx_clock_get_monotonic();
            LOG("FL_RESUME_PART pid=%d t0_ms=%ld a_ms=%ld b_ms=%ld c_ms=%ld d_ms=%ld e_ms=%ld f_ms=%ld total_ms=%ld publish_us=%ld\n",
                pid, (long)(fork_t0 / 1000000), (long)((fork_m[1] - fork_m[0]) / 1000000),
                (long)((fork_m[2] - fork_m[1]) / 1000000), (long)((fork_m[3] - fork_m[2]) / 1000000),
                (long)((fork_m[4] - fork_m[3]) / 1000000), (long)((fork_m[5] - fork_m[4]) / 1000000),
                (long)((fork_m[6] - fork_m[5]) / 1000000), (long)((fork_m[6] - fork_t0) / 1000000),
                (long)((fork_m[7] - fork_m[4]) / 1000));
        }
        long entered_ns = zx_clock_get_monotonic();
        atomic_store_explicit(&fl_eg_in_ms, entered_ns / 1000000, memory_order_relaxed);
        int reason = enter_guest(epoch, &fp);
        // The page-fault retry below may immediately re-enter restricted
        // mode. Normalize kernel output before ANY retry or signal delivery.
        unsigned extra = restricted_exit_flags(state, reason);
        if (extra && !flag_samples++)
            LOG("FL_RESTRICTED_FLAGS pid=%d tid=%d reason=%d extra=%x\n", pid, tid, reason, extra);
        struct fault_sample trap;
        if (reason == ZX_RESTRICTED_REASON_EXCEPTION) {
            if (web_launcher) {
                const zx_exception_report_t *rep = &((zx_restricted_exception_t *)state)->exception;
                zx_arm64_exc_data_t arm = rep->context.arch.u.arm_64;
                GATE_LOCK();
                int retry = guest_code_fault(arm.far, arm.esr);
                GATE_UNLOCK();
                if (retry)
                    continue;
            }
            sample_fault(&trap, state, epoch, ld.base);
        }
        long returned_ns = zx_clock_get_monotonic();
        atomic_store_explicit(&fl_eg_out_ms, returned_ns / 1000000, memory_order_relaxed);
        if (trace_leader) {
            if (!preload.entered)
                preload.entered = entered_ns;
            preload.guest += returned_ns - entered_ns;
        }
        atomic_store_explicit(&fl_eg_reason, reason, memory_order_relaxed);
        if (reason == ZX_ERR_BAD_STATE) {
            // As in Starnix restricted_enter_loop, invalid guest registers
            // force SIGSEGV/SI_KERNEL. If even the handler cannot enter,
            // terminate the guest instead of losing a worker or spinning.
            LOG("FL_RESTRICTED_REJECT pid=%d tid=%d pc=%lx cpsr=%x\n",
                pid, tid, state->pc, state->cpsr);
            GATE_LOCK();
            if (rejected)
                terminate_guest_locked(11);
            deliver_fault_locked(tid, state, &fp, init, ld, (struct fl_fault){11, 128, 0, 0});
            GATE_UNLOCK();
            rejected = 1;
            continue;
        }
        if (reason == ZX_RESTRICTED_REASON_KICK) {
            ++frame_ref.kicks;
            continue;
        }
        rejected = 0;
        if (state->pc - init.base < FL_LOADER_WINDOW) {
            static _Atomic unsigned loader_samples;
            unsigned sample = atomic_fetch_add_explicit(&loader_samples, 1, memory_order_relaxed) + 1;
            if (sample <= 8 || !(sample & (sample - 1)))
                LOG("FL_INIT_PC +%lx syscall=%lu\n", state->pc - init.base, state->x[8]);
        }
        uint64_t *x = state->x;
        if (reason) {
            if (reason != ZX_RESTRICTED_REASON_EXCEPTION) {
                LOG("FL_STOP pid=%d reason=%d pc=%lx\n", pid, reason, state->pc);
                return 2;
            }
            const zx_exception_report_t *report = &((zx_restricted_exception_t *)state)->exception;
            zx_arm64_exc_data_t arm = report->context.arch.u.arm_64;
            struct fl_fault fault = decode_fault(report->header.type, arm.esr, state->pc, arm.far);
            GATE_LOCK();
            report_fault_views(&trap, state, tid);
            // Match guest_memory_fault_diag: the protector failure path
            // can leave guard bytes on the stack and in comparison registers.
            if (!ld.base || state->pc - ld.base != 0xb78e4 || arm.far) {
                guest_memory_trap_maps(arm.far, state->sp, trap.object, trap.unlink ? 0 : trap.arena);
                report_fault_sample(&trap, tid);
            }
            if (fault.sig == 11 && fault.code == 1 && guest_shared_eof_fault(arm.far))
                fault = (struct fl_fault){7, 2, arm.far, arm.esr}; // SIGBUS, BUS_ADRERR
            uintptr_t module_off = 0;
            const char *mod = guest_bbox_module(state->pc, &module_off);
            fl_bbox_exception(tid, report->header.type, arm.esr >> 26, fault.sig, fault.code, mod, module_off);
            report_hilog(pid, tid);
            report_pc(pid, state->pc);
            report_pc(pid, x[30]);
            struct fl_trace trace = {state->sp, x[29], state->pc, trace_limit, trace_module};
            fl_trace_bind(&trace);
            char frames[2048];
            int status = save_cur_stack_trace_tsk(tid, frames, sizeof frames, true);
            fl_trace_bind(NULL);
            if (status)
                LOG("FL_TRACE pid=%d rc=%d\n", pid, status);
            for (char *frame_text = frames, *end; (end = strchr(frame_text, '\n')); frame_text = end + 1) {
                *end = 0;
                LOG("FL_TRACE pid=%d %s\n", pid, frame_text);
            }
            // Hold gate continuously through the entire fault report and fault
            // delivery. Releasing gate here let a sibling thread run exit_group
            // and zx_process_exit(code) mid-dump (r27 settingsdata exited 0 at
            // ms=184.785 during FL_DIAGFD), truncating the dump and turning a
            // fatal SIGSEGV into clean exit status 0. guest_memory_fault_diag
            // uses only zx_object_get_info, by_fd, copy_from_user and
            // zx_debug_write (never re-enters gate), so holding gate cannot
            // self-deadlock and also makes by_fd/fd_table reads race-free.
            for (unsigned j = 0; j < 32; j++) {
                struct history h = history[(i + j) % 32];
                LOG("FL_LAST pid=%d nr=%ld a=%lx b=%lx c=%lx d=%lx rc=%ld\n", pid, h.nr, h.a, h.b,
                    h.c, h.d, h.rc);
            }
            // A bad return can lose both the faulting PC and the chain.
            // Report the last service boundaries, then candidate return
            // addresses only from the bounded guest stack, never its data.
            if (arm.esr >> 26 == 0x20 && state->pc < 4096) {
                for (unsigned j = 1; j <= 4; ++j) {
                    struct history h = history[(i - j) % 32];
                    LOG("FL_BAD_RETURN pid=%d back=%u nr=%ld pc=%lx lr=%lx fp=%lx sp=%lx\n",
                        pid, j, h.nr, h.pc, h.lr, h.fp, h.sp);
                }
                size_t left = guest_stack_left(state->sp);
                for (unsigned at = 0, seen = 0; at + 8 <= left && at < 2048 && seen < 16; at += 8) {
                    uintptr_t candidate, offset = 0, lo, hi;
                    if (__arch_copy_from_user(&candidate, (void *)(state->sp + at), 8))
                        break;
                    candidate &= 0xffffffffffffUL;
                    if (candidate < 4096 || (candidate & 3))
                        continue;
                    const char *name = trace_module(candidate - 4, &offset, &lo, &hi);
                    if (name && strcmp(name, "anon")) {
                        LOG("FL_STACK_CANDIDATE pid=%d at=%u module=%s call=%lx\n", pid, at, name, offset);
                        ++seen;
                    }
                }
            }
            LOG("FL_FAULT sp=%lx x22=%lx x25=%lx far=%lx type=%x esr=%x sig=%u code=%u tid=%d\n",
                state->sp, x[22], x[25], arm.far, report->header.type, arm.esr, fault.sig, fault.code, tid);
            if (ld.base && state->pc - ld.base == 0xb78e4 && !arm.far) {
                // A leaf failure may have no frame of its own in the FP walk.
                uintptr_t call_off = 0, call_lo = 0, call_hi = 0;
                const char *caller = x[30] >= 4 ?
                    trace_module(x[30] - 4, &call_off, &call_lo, &call_hi) : NULL;
                if (caller)
                    LOG("FL_FRAME_CALL pid=%d tid=%d module=%s off=%lx\n", pid, tid, caller, call_off);
                struct frame_result cmp = frame_compare(&frame_ref, ld.base, x[30], x[29],
                                                        state->sp, x[9]);
                LOG("FL_FRAME_CHECK pid=%d tid=%d unchanged=%d binding=%d frame_global=%d "
                    "frame_reg=%d z=%u kicks=%u restores=%u frame_zero=%d\n", pid, tid, cmp.global_unchanged,
                    cmp.binding, cmp.frame_global, cmp.frame_reg, (unsigned)(state->cpsr >> 30) & 1,
                    frame_ref.kicks, frame_ref.restores, cmp.frame_zero);
            }
            guest_memory_fault_diag(x, arm.far, state->sp, state->pc, ld.base);
            LOG("FL_STOP pid=%d reason=%d pc=%lx ld_offset=%lx lr=%lx init_lr=%lx\n", pid, reason,
                state->pc, state->pc - ld.base, x[30], x[30] - init.base);
            if (!fault.sig) {
                GATE_UNLOCK();
                return 2;
            }
            deliver_fault_locked(tid, state, &fp, init, ld, fault);
            GATE_UNLOCK();
            continue;
        }
        // Every guest SVC, including exit, sigreturn and fast paths, crosses
        // this check before dispatch, flag translation or user memory access.
        enum sc_outcome sc = seccomp_check(tid, state, &fp, init, ld);
        if (sc == SC_SKIP)
            continue;
        if (sc == SC_END_THREAD)
            goto thread_exit;
        // AppSpawn workers created after transitioning to the HAP domain
        // still participate in the same process gate and stall observer.
        if (sample || watch_install || spawn_image)
            gate_boundary = ((uint64_t)(unsigned)tid << 32) | (uint32_t)x[8];
        long nr = (int32_t)x[8];
        unsigned sc_s = atomic_fetch_add_explicit(&fl_sc_ring_next, 1, memory_order_relaxed) & 31;
        sc_slot = sc_s;
        atomic_store_explicit(&fl_sc_ring[sc_s].done, 0, memory_order_relaxed);
        atomic_store_explicit(&fl_sc_ring[sc_s].nr, nr, memory_order_relaxed);
        long sc_start_ns = zx_clock_get_monotonic();
        long sc_start_ms = sc_start_ns / 1000000;
        atomic_store_explicit(&fl_sc_ring[sc_s].t0, sc_start_ms, memory_order_relaxed);
        // A slow pread adjacent to a pager resize can also be descheduling
        // or a gate wait. Sample only startup file operations on the leader.
        zx_info_task_runtime_t io_before;
        int measure_io = trace_leader && i < 65536 &&
            (nr == FL_pread64 || nr == FL_read || nr == FL_mmap) &&
            !zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME, &io_before,
                                sizeof io_before, NULL, NULL);
        int measure_render = render_io && i < 65536 &&
            (nr == FL_openat || nr == FL_faccessat || nr == FL_newfstatat || nr == FL_mmap ||
             nr == FL_read || nr == FL_pread64) &&
            !zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME, &io_before,
                                sizeof io_before, NULL, NULL);
        long io_gate_ns = 0;
        long spawn_ms = 0, spawn_ns = 0;
        if (trace_spawn) {
            spawn_ns = zx_clock_get_monotonic();
            spawn_ms = spawn_ns / 1000000;
            if (tid == pid) {
                atomic_store(&spawn_nr, nr);
                atomic_store(&spawn_count, i + 1);
                atomic_store(&spawn_start_ms, spawn_ms);
            }
        }
        long result;
        // These IDs belong to the calling PAL task. No credentials, file
        // state or guest memory are consulted. Keep seccomp above this
        // branch and the normal completion and signal path below it.
        if (nr == FL_gettid || nr == FL_getpid) {
            result = nr == FL_gettid ? zircon_linux_tid() : zircon_linux_pid();
            if (pidns_root && result == pidns_root)
                result = 1;
            goto syscall_completed;
        }
        uint64_t ns_args[6];
        if (pidns_root) {
            int status = pidns_translate(nr, x, ns_args);
            if (status < 0) {
                result = status;
                goto syscall_completed;
            }
            if (status)
                x = ns_args;
        }
        // Private wait/wake operations use the local queue lock and checked
        // user copies. Preserve block notifications and signal interruption
        // inside futex_call, plus full tracing for watched system services.
        if (nr == FL_futex && !sample && !watch_install && !watch_push &&
            ((unsigned)x[1] == 128u || (unsigned)x[1] == 129u ||
             (unsigned)x[1] == 137u || (unsigned)x[1] == 138u)) {
            result = futex_call(x);
            goto syscall_completed;
        }
        // Read-only clocks have no descriptor or DAC dependency. guest_clock
        // handles the CPU accounting lock and safe user copy itself. Keep time
        // changes and sleep/alarm permission checks on the normal path.
        if (nr == FL_gettimeofday || nr == FL_clock_getres || nr == FL_clock_gettime)
            goto read_clock;
        int package_candidate = nr == FL_lseek || nr == FL_read || nr == FL_pread64 ||
                                nr == FL_readv || nr == FL_preadv || nr == FL_preadv2;
        int64_t queued = (sample || watch_install) && package_candidate ? zx_clock_get_monotonic() : 0;
        GATE_LOCK();
        if (measure_io || measure_render)
            io_gate_ns = atomic_load_explicit(&gate_owner_ns, memory_order_relaxed) -
                         (measure_render ? sc_start_ns : spawn_ns);
        if (watch_push && tid != pid)
            push_boundary(state, tid, nr);
        if (watch_bbox) {
            // Snapshot only the futex address or ioctl fd and operation. Guest
            // registers may already have changed when a watchdog probes them.
            int wait = nr == FL_futex || nr == FL_ioctl;
            bbox_trace_syscall(epoch, nr, sc_start_ms, atomic_load_explicit(&gate_owner_ns, memory_order_relaxed),
                               wait ? x[0] : 0, wait ? x[1] : 0);
        }
        int64_t acquired = queued ? atomic_load_explicit(&gate_owner_ns, memory_order_relaxed) : 0;
        if (sample || watch_install)
            watch_note_regs((unsigned)(epoch - restricted), (unsigned)tid, state);
        if (sample)
            *sample = (struct boundary){i + 1, x[8], x[30], tid};
        struct foundation_sample wait_sample;
        int emit_wait = 0;
        if (sample && x[8] == FL_futex) {
            unsigned seq = binder_install_sequence();
            if (seq || sample < boundaries + 17 || binder_install_replies())
                emit_wait = foundation_wait(&wait_sample, tid, state, seq);
        }
        appspawn_syscall_boundary(state, tid, watch_mode, i + 1);
        int dac_status = bind_guest_dac();
        // liblinux_ctx_guard (zircon-pal/vfs-kbuild.h) would reacquire
        // this same gate. Keep the descriptor selected under the gate for
        // immutable archive IO after seccomp and credential binding.
        int package_io = !dac_status && package_candidate ?
                         guest_package_io_locked(nr, x, &result) : 0;
        // The guest gate is distinct from a user ZIP mutex. Attribute only
        // uninterrupted holds to this syscall (prefetch may drop the gate).
        unsigned log_gate = 0;
        struct io_gate_stats { uint64_t wait, hold, peak_wait, peak_hold; unsigned n, split; };
        struct io_gate_stats snapshot = {0};
        if (package_io && acquired) {
            static struct io_gate_stats stats[3][2];
            struct io_gate_stats *g = &stats[package_io - 1][nr == FL_lseek];
            uint64_t wait_ns = acquired - queued;
            g->wait += wait_ns;
            if (wait_ns > g->peak_wait)
                g->peak_wait = wait_ns;
            if (atomic_load_explicit(&gate_owner_ns, memory_order_relaxed) == acquired) {
                uint64_t hold_ns = zx_clock_get_monotonic() - acquired;
                g->hold += hold_ns;
                if (hold_ns > g->peak_hold)
                    g->peak_hold = hold_ns;
            } else {
                ++g->split;
            }
            ++g->n;
            if (g->n == 64 || !(g->n % 8192) ||
                (wait_ns >= 100000000 && wait_ns == g->peak_wait)) {
                snapshot = *g;
                log_gate = 1;
            }
        }
        GATE_UNLOCK();
        if (emit_wait)
            foundation_emit(tid, &wait_sample);
        if (log_gate)
            LOG("FL_PACKAGE_GATE pid=%d band=%d seek=%d n=%u split=%u wait_us=%lu peak_wait_us=%lu hold_us=%lu peak_hold_us=%lu\n",
                pid, package_io, nr == FL_lseek, snapshot.n, snapshot.split,
                (unsigned long)(snapshot.wait / 1000), (unsigned long)(snapshot.peak_wait / 1000),
                (unsigned long)(snapshot.hold / 1000), (unsigned long)(snapshot.peak_hold / 1000));
        TRY(dac_status);
        if (package_io)
            goto syscall_completed;
        if ((nr == FL_tgkill && (int)x[0] == pid && (int)x[1] == tid && (int)x[2] == 6) ||
            (nr == FL_tkill && (int)x[0] == tid && (int)x[1] == 6) ||
            (nr == FL_kill && (int)x[0] == pid && (int)x[1] == 6)) {
            // The last short notification write can be far beyond the boot
            // trace cutoff. Keep only scalar fields, never the user buffer.
            for (unsigned j = 1; j <= 32 && j <= i; ++j) {
                struct history h = history[(i - j) % 32];
                if ((h.nr == FL_epoll_ctl || h.nr == FL_epoll_pwait ||
                     h.nr == FL_epoll_pwait2) && h.rc < 0) {
                    LOG("FL_ABORT_EPOLL pid=%d tid=%d nr=%ld epfd=%d target=%d rc=%ld back=%u\n",
                        pid, tid, h.nr, (int)h.a, h.nr == FL_epoll_ctl ? (int)h.c : -1, h.rc, j);
                    break;
                }
                if (h.nr == FL_write && (h.c == 8 || h.c == 1) && h.rc != h.c) {
                    LOG("FL_ABORT_WRITE pid=%d tid=%d fd=%d bytes=%ld rc=%ld back=%u\n",
                        pid, tid, (int)h.a, h.c, h.rc, j);
                    break;
                }
            }
            if (web_launcher)
                for (unsigned j = 0; j < 32; ++j) {
                    struct history h = history[(i + j) % 32];
                    LOG("FL_WEB_ABORT pid=%d nr=%ld rc=%ld len=%lx prot=%lx flags=%lx\n",
                        pid, h.nr, h.rc, h.nr == FL_mmap || h.nr == FL_mprotect ? h.b : 0L,
                        h.nr == FL_mmap || h.nr == FL_mprotect ? h.c : 0L, h.nr == FL_mmap ? h.d : 0L);
                }
            trace_self_abort(tid, state);
            frame_abort_detail(guest_interpreter_base(), state->pc, state->sp, x[29], pid, tid);
        }
        switch (nr) {
        case FL_prctl:
            if ((uint32_t)x[0] != 0x534b4241u)
                goto generic_call;
            GATE_LOCK();
            result = block_control(x[1], x[2], x[3], state->tpidr_el0);
            {
                static unsigned seen[7][2];
                unsigned op = x[1] <= 6 ? (unsigned)x[1] : 0;
                if (!seen[op][result < 0]++)
                    LOG("FL_BLOCKAWARE pid=%d op=%u rc=%ld\n", pid, op, result);
            }
            GATE_UNLOCK();
            break;
        case FL_bpf:
            GATE_LOCK();
            result = guest_bpf((unsigned long)x[0], (uintptr_t)x[1], (size_t)x[2]);
            // MAP_LOOKUP_AND_DELETE_ELEM drains until a negative errno.
            // Sample termination separately from data, without logging values.
            if (x[0] == 21) {
                static unsigned drained[3];
                unsigned n = ++drained[result < 0 ? 0 : result == 0 ? 1 : 2];
                if (!(n & (n - 1)))
                    LOG("FL_BPF_POP pid=%d rc=%ld n=%u\n", pid, result, n);
            }
            GATE_UNLOCK();
            break;
        case FL_seccomp:
            GATE_LOCK();
            result = guest_seccomp(x[0], x[1], x[2]);
            GATE_UNLOCK();
            break;
        case FL_timer_create:
        case FL_timer_delete:
        case FL_timer_settime:
        case FL_timer_gettime:
        case FL_timer_getoverrun:
            result = guest_posix_timer(tid, nr, x);
            break;
        case FL_getitimer:
        case FL_setitimer:
            result = guest_itimer(nr, x);
            break;
        case FL_nanosleep:
            result = guest_nanosleep(tid, x);
            break;
        case FL_getrusage:
        case FL_times:
            GATE_LOCK();
            result = guest_usage(tid, nr, x);
            GATE_UNLOCK();
            break;
        case FL_clock_gettime:
        case FL_clock_settime:
        case FL_settimeofday:
        case FL_clock_getres:
        case FL_gettimeofday:
        case FL_clock_nanosleep:
        read_clock:
            result = guest_clock(tid, nr, x);
            if (nr == FL_clock_gettime && (int)x[0] == 1 && result < 0) {
                static atomic_uint failures;
                unsigned n = atomic_fetch_add_explicit(&failures, 1, memory_order_relaxed) + 1;
                if (n <= 8 || !(n & (n - 1)))
                    LOG("FL_CLOCK_MONOTONIC pid=%d tid=%d rc=%ld n=%u\n", pid, tid, (long)result, n);
            }
            break;
        case FL_pidfd_open:
            result = guest_pidfd_open((int)x[0], (unsigned)x[1]);
            break;
        case FL_pidfd_send_signal:
            result = guest_pidfd_send_signal((int)x[0], (int)x[1], x[2], (unsigned)x[3]);
            break;
        case FL_kill: {
            int target = (int)x[0];
            if (target > 0 && x[1] == 1 && !strcmp(guest_domain(), "u:r:hishell_hap:s0")) {
                static atomic_uint shell_hups;
                if (atomic_fetch_add(&shell_hups, 1) < 4) {
                    char frames[2048] = {0};
                    GATE_LOCK();
                    int rc = collect_frames(tid, state, frames, sizeof frames);
                    // Only bounded descriptor metadata, never command text or buffers.
                    extern int file_fd_socket_meta(int fd);
                    for (unsigned j = 1; j <= 32 && j <= i; ++j) {
                        struct history h = history[(i - j) % 32];
                        if (h.nr != FL_read && h.nr != FL_write && h.nr != FL_close &&
                            h.nr != FL_epoll_pwait && h.nr != FL_epoll_pwait2 &&
                            h.nr != FL_epoll_ctl && h.nr != FL_wait4 && h.nr != FL_ioctl)
                            continue;
                        LOG("FL_SHELL_RECENT pid=%d tid=%d back=%u nr=%ld fd=%d sock=%d rc=%ld\n",
                            pid, tid, j, h.nr, (int)h.a, file_fd_socket_meta((int)h.a), h.rc);
                    }
                    GATE_UNLOCK();
                    LOG("FL_SHELL_HUP pid=%d tid=%d target=%d ms=%ld unwind=%d\n", pid, tid,
                        target, (long)(zx_clock_get_monotonic()/1000000), rc);
                    for (char *start = frames, *end; (end = strchr(start, '\n')); start = end + 1) {
                        *end = 0;
                        LOG("FL_SHELL_FRAME pid=%d tid=%d %s\n", pid, tid, start);
                    }
                }
            }
            if (target == -1 || target == (-2147483647 - 1))
                result = -95;
            else if (target > 0)
                result = fl_route_signal(FL_SIGNAL_PID, target, (int)x[1]);
            else {
                GATE_LOCK();
                int group = target ? -target : pgid;
                GATE_UNLOCK();
                result = fl_route_signal(FL_SIGNAL_GROUP, group, (int)x[1]);
            }
            break;
        }
        case FL_rt_sigpending: {
            GATE_LOCK();
            uint64_t pending = (signals[fl_thread_slot(tid, pid)].queued | shared_signals.pending) & blocked;
            GATE_UNLOCK();
            result = x[1] > 8 ? -22 : (__arch_copy_to_user((void *)x[0], &pending, x[1]) ? -14 : 0);
            break;
        }
        case FL_tgkill:
            result = send_thread_signal(x[0], x[1], x[2]);
            break;
        case FL_tkill:
            result = send_thread_signal(pid, x[0], x[1]);
            break;
        case FL_rt_sigqueueinfo:
        case FL_rt_tgsigqueueinfo:
            result = guest_queue_signal(x, nr == FL_rt_tgsigqueueinfo);
            break;
        case FL_rt_sigreturn:
            GATE_LOCK();
            result = restore_signal_frame(state, &fp, init, ld);
            GATE_UNLOCK();
            if (result) {
                LOG("FL_SIGRETURN_FAIL pid=%d tid=%d rc=%ld sp=%lx\n", pid, tid, result, state->sp);
                terminate_guest(11);
            }
            ++frame_ref.restores;
            signal_thread(tid, blocked, 1);
            continue; // x0 was restored from the frame.
        case FL_rt_sigsuspend:
            result = suspend_signal(tid, state, &fp, init, ld);
            if (result == 1)
                continue;
            break;
        case FL_rt_sigtimedwait:
            result = wait_signal(tid, x);
            break;
        case FL_rt_sigaction:
            result = guest_sigaction(x);
            break;
        case FL_sigaltstack: {
            result = zircon_linux_sigaltstack((const void *)x[0], (void *)x[1], state->sp);
            static atomic_uint samples;
            if (x[0] && x[1] && atomic_fetch_add(&samples, 1) < 2)
                LOG("FL_ALTSTACK pid=%d tid=%d exchange rc=%ld\n", pid, tid, result);
            break;
        }
        case FL_rt_sigprocmask: {
            uint64_t mask = 0;
            if (x[3] != 8 || (x[1] && x[0] > 2)) {
                result = -22;
                break;
            }
            if ((x[1] && __arch_copy_from_user(&mask, (void *)x[1], 8)) ||
                (x[2] && __arch_copy_to_user((void *)x[2], &blocked, 8))) {
                result = -14;
                break;
            }
            if (x[1]) {
                mask &= ~((1UL << 8) | (1UL << 18));
                blocked = x[0] == 0 ? blocked | mask : x[0] == 1 ? blocked & ~mask : mask;
                signal_thread(tid, blocked, 1);
            }
            result = 0;
            break;
        }
        case FL_membarrier:
            result = guest_membarrier(x[0], x[1]);
            if (sample && tid == pid) {
                static unsigned reports;
                if (reports++ < 5)
                    LOG("FL_MEMBARRIER pid=%d cmd=%lu flags=%lu rc=%ld\n", pid, x[0], x[1], result);
            }
            break;
        case FL_set_robust_list:
        case FL_get_robust_list:
            result = guest_robust_list(tid, nr, x);
            break;
        case FL_futex: {
            result = futex_call(x);
            // Distinguish optional operations and PI mutexes from ordinary
            // contention. Log only module offsets, never guest words or pointers.
            unsigned cmd = (unsigned)x[1] & ~0x180u;
            if (result == -38 || cmd == 5 || (cmd >= 6 && cmd <= 8) || (cmd >= 11 && cmd <= 13)) {
                static atomic_uint reports[15][2];
                unsigned n = atomic_fetch_add(&reports[cmd < 14 ? cmd : 14][result < 0], 1);
                if (n < 2) {
                    lock_guest();
                    uintptr_t off = 0, lo = 0, hi = 0;
                    const char *module = trace_module(state->pc - 4, &off, &lo, &hi);
                    uintptr_t caller = 0;
                    const char *parent = trace_module((x[30] & 0x00ffffffffffffffUL) - 4, &caller, &lo, &hi);
                    LOG("FL_FUTEX_OP pid=%d tid=%d cmd=%u flags=%x rc=%ld site=%.60s+%lx caller=%.60s+%lx\n",
                        pid, tid, cmd, (unsigned)x[1] & 0x180, result, module ? module : "?", off,
                        parent ? parent : "?", caller);
                    unlock_guest();
                }
            }
            break;
        }
        case FL_exit:
        case FL_exit_group:
            // Teardown below consumes the exit status without returning to EL0.
            result = 0;
            break;
        case FL_sched_yield:
            yield();
            result = 0;
            break;
        case FL_waitid:
        case FL_wait4: {
            unsigned opts = (unsigned)x[nr == FL_waitid ? 3 : 2];
            int wanted = (int)x[nr == FL_waitid ? 1 : 0];
            // OH WaitPidTimeout polls one child with WNOHANG. Track the
            // sequence separately from the duration of any individual call.
            static _Thread_local struct {
                int child;
                unsigned generation, polls;
                zx_time_t first;
            } init_poll;
            int polling = pid == 1 && nr == FL_wait4 && (opts & FL_WNOHANG) &&
                          wanted > 1 && wanted < FL_PID_LIMIT;
            unsigned generation = polling ? fl_session_generation(wanted) : 0;
            zx_time_t t0 = pid == 1 && (polling || !(opts & FL_WNOHANG))
                               ? zx_clock_get_monotonic() : 0;
            result = nr == FL_waitid ?
                wait_child_id((int)x[0], wanted, x[2], opts, x[4]) :
                wait_child(wanted, x[1], opts, x[3]);
            if (polling) {
                if (init_poll.child != wanted || init_poll.generation != generation) {
                    init_poll.child = wanted;
                    init_poll.generation = generation;
                    init_poll.first = t0;
                    init_poll.polls = 0;
                }
                unsigned n = ++init_poll.polls;
                if ((!result && !(n & (n - 1))) || (result && n > 1))
                    LOG("FL_INIT_POLL tid=%d child=%d gen=%u n=%u rc=%ld start_ms=%ld elapsed_ms=%ld\n",
                        tid, wanted, generation, n, result, (long)(init_poll.first / 1000000),
                        (long)((zx_clock_get_monotonic() - init_poll.first) / 1000000));
                if (result)
                    init_poll.child = 0;
            } else if (t0) {
                zx_time_t end = zx_clock_get_monotonic();
                if (end - t0 >= 100000000)
                    LOG("FL_INIT_WAIT tid=%d nr=%ld wanted=%d result=%ld start_ms=%ld end_ms=%ld\n",
                        tid, nr, wanted, result, (long)(t0 / 1000000), (long)(end / 1000000));
            }
            break;
        }
        case FL_clone:
            frame_baseline(&frame_ref, ld.base);
            if (x[0] & 0x10000)
                result = spawn_thread(state, init, ld, &fp);
            else {
                GATE_LOCK();
                result = clone_guest(init, ld, state, &fp);
                GATE_UNLOCK();
                // A burst of early service forks should yield to runnable
                // children when clients are waiting for the context manager.
                // Neither child progress nor publication is required to return.
                if (result > 0 && pid == 1 && hub_binder_boot_waiters())
                    thrd_yield();
            }
            break;
        case FL_execve:
        case FL_execveat: {
            GATE_LOCK();
            result = task_exec_check();
            GATE_UNLOCK();
            if (result)
                break;
            int dirfd = nr == FL_execve ? -100 : (int)x[0];
            unsigned eflags = nr == FL_execve ? 0u : (unsigned)x[4];
            uintptr_t path_arg = nr == FL_execve ? x[0] : x[1];
            uintptr_t argv_arg = nr == FL_execve ? x[1] : x[2];
            uintptr_t envp_arg = nr == FL_execve ? x[2] : x[3];
            if (eflags & ~(0x1000u | 0x100u)) { // AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW
                result = -22;
                break;
            }
            char path[512];
            result = getpath(path, path_arg);
            if (result)
                break;
            LOG("FL_EXEC %s pid=%d\n", path, pid);
            if (pid == 1 && !stage && !strcmp(path, "/bin/init") && dirfd == -100)
                switch_root();
            if (arg || secondary_tasks_busy() || (stage && pid == 1)) {
                result = -2;
                break;
            }
            const struct file *next = NULL;
            if (!path[0]) {
                if (!(eflags & 0x1000u) || dirfd == -100) {
                    result = eflags & 0x1000u ? -9 : -2;
                    break;
                }
                next = by_fd(dirfd);
                if (!next) {
                    result = -9;
                    break;
                }
                if (strlen(next->path) >= sizeof path) {
                    result = -36;
                    break;
                }
                strcpy(path, next->path);
            } else if (dirfd != -100 || path[0] != '/' || (eflags & 0x100u)) {
                char resolved[512];
                next = guest_exec_at(dirfd, path, !(eflags & 0x100u), resolved);
                if (next)
                    strcpy(path, resolved);
            } else {
                next = guest_exec_lookup(path);
            }
            if (!next) {
                result = -2;
                break;
            }
            total = 0;
            result = capture(argv_arg);
            if (result)
                break;
            // Linux >=5.18 supplies a single empty argv[0] for an empty argv.
            if (!total) {
                strings[0][0] = 0;
                total = 1;
            }
            argc = total;
            result = capture(envp_arg);
            if (result)
                break;
            if (!strcmp(exe_path, STORAGE_DAEMON_PATH))
                storage_drop_env(strings, argc, &total);
            LOG("FL_ARGS argc=%u argv0=%s argv1=%s\n", argc, strings[0],
                argc > 1 ? strings[1] : "");
            int script = script_args(next->data, next->size, path, strings, &argc, &total);
            if (script < 0) {
                result = script;
                break;
            }
            if (script) {
                if (!(next->mode & 0111)) {
                    result = -13;
                    break;
                }
                next = guest_exec_lookup(strings[0]);
                if (!next || !(next->mode & 0111)) {
                    result = next ? -13 : -2;
                    break;
                }
                LOG("FL_SCRIPT pid=%d interpreter=%s script=%s\n", pid, strings[0], path);
            }
            if ((next->mode >> 12) != 8 || !(next->mode & 0111)) {
                result = -13;
                break;
            }
            if (!next->data || next->size < sizeof(Elf64_Ehdr) || memcmp(next->data, ELFMAG, SELFMAG)) {
                result = -8;
                break;
            }
            const Elf64_Ehdr *eh = (const void *)next->data;
            if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phoff > next->size ||
                (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr) > next->size - eh->e_phoff) {
                result = -8;
                break;
            }
            interp_path[0] = 0;
            int interp_rc = 0;
            const Elf64_Phdr *ph = (const void *)((const unsigned char *)next->data + eh->e_phoff);
            for (unsigned i = 0; i < eh->e_phnum; ++i) {
                if (ph[i].p_type != PT_INTERP)
                    continue;
                if (!ph[i].p_filesz || ph[i].p_offset > next->size ||
                    ph[i].p_filesz > next->size - ph[i].p_offset || ph[i].p_filesz >= sizeof interp_path) {
                    interp_rc = -8;
                    break;
                }
                memcpy(interp_path, (const unsigned char *)next->data + ph[i].p_offset, ph[i].p_filesz);
                interp_path[ph[i].p_filesz - 1] = 0;
                if (!memchr(interp_path, 0, ph[i].p_filesz)) {
                    interp_rc = -8;
                    break;
                }
                if (interp_path[0] && !guest_exec_lookup(interp_path)) {
                    if (strstr(interp_path, "ld-musl-aarch64")) {
                        interp_path[0] = 0; // default musl path resolved at restart
                    } else {
                        interp_rc = -2; // PT_INTERP missing: ENOENT like Linux open_exec
                    }
                }
                break;
            }
            if (interp_rc) {
                result = interp_rc;
                break;
            }
            // This runner never elevates from set-id or file caps. It cannot
            // prove an arbitrary domain transition narrows privileges, so
            // fail before dismantling the original image when NNP is set.
            if (filter_nnp() && guest_exec_domain_pending()) {
                result = -1;
                break;
            }
            GATE_LOCK();
            result = jitfort_exec(current_prctl_slot());
            if (!result)
                block_reset();
            GATE_UNLOCK();
            if (result)
                break;
            if (tasks)
                atomic_fetch_or(&tasks->proc[pid].sequence, 1u);
            strcpy(execfn, path);
            prog = next;
            guest_robust_shutdown();
            atomic_store_explicit(&trace_ld, 0, memory_order_relaxed);
            atomic_store_explicit(&trace_app, 0, memory_order_release);
            TRY(zx_vmar_destroy(init.region));
            zx_handle_close(init.region);
            TRY(zx_vmar_destroy(ld.region));
            zx_handle_close(ld.region);
            reset_dispositions();
            // Linux exec flushes pending shared and per-thread signals.
            GATE_LOCK();
            uint64_t flush_bits = shared_signals.pending;
            while (flush_bits) {
                unsigned bi = __builtin_ctzl(flush_bits);
                flush_bits &= flush_bits - 1;
                drop_values(0, bi, 1);
            }
            shared_signals.pending = 0;
            memset(shared_signals.extra, 0, sizeof shared_signals.extra);
            for (unsigned si = 1; si < FL_THREAD_SLOTS; ++si) {
                if (!signals[si].queued)
                    continue;
                uint64_t qb = signals[si].queued;
                signals[si].queued = 0;
                memset(signals[si].count, 0, sizeof signals[si].count);
                while (qb) {
                    unsigned bi = __builtin_ctzl(qb);
                    qb &= qb - 1;
                    drop_values(si, bi, 1);
                }
            }
            fl_signalfd_refresh();
            GATE_UNLOCK();
            barrier_registered = 0;
            fl_altstack_restore(NULL);
            reset_vm();
            TRY(zx_vmar_destroy(stack_region));
            zx_handle_close(stack_region);
            if (stack_vmo) {
                zx_handle_close(stack_vmo);
                stack_vmo = 0;
            }
            resources.clear = 0;
            current_clear_tid = 0;
            TRY(new_stack());
            GATE_LOCK();
            pthread_mutex_lock(&signal_exit_lock);
            guest_exec_ids();
            encaps_exec(&fl_encaps);
            pthread_mutex_unlock(&signal_exit_lock);
            GATE_UNLOCK();
            if (!filter_nnp())
                commit_domain();
            close_on_exec();
            exec_completed = 1;
            stage++;
            goto restart;
        }
        case FL_set_tid_address:
            resources.clear = x[0];
            current_clear_tid = x[0];
            result = pidns_root == tid ? 1 : tid;
            break;
        case FL_getppid:
            result = pidns_root ? fl_pidns_inner(fl_session_parent()) : fl_session_parent();
            break;

        case FL_getrandom: {
            unsigned char bytes[256];
            size_t n = x[1] < sizeof bytes ? x[1] : sizeof bytes;
            if (liblinux_pal_get_random_bytes(bytes, n)) {
                result = -5;
                break;
            }
            result = __arch_copy_to_user((void *)x[0], bytes, n) ? -14 : (long)n;
            break;
        }
        case FL_mprotect: {
            GATE_LOCK();
            struct image *im = x[0] - init.base < FL_LOADER_WINDOW ? &init
                               : ld.base && x[0] - ld.base < FL_LOADER_WINDOW ? &ld
                                                             : NULL;
            if (x[0] - (uintptr_t)stack < STACK_SIZE && x[1] &&
                x[1] <= STACK_SIZE - (x[0] - (uintptr_t)stack)) {
                result =
                    x[2] <= 3 && !zx_vmar_protect(stack_region, x[2], x[0], UP(x[1])) ? 0 : -13;
            } else if (!im) {
                result = vm_call(nr, x);
            } else
                result = x[2] == 1 && !zx_vmar_protect(im->region, ZX_VM_PERM_READ, x[0], x[1])
                             ? 0
                             : -13;
            GATE_UNLOCK();
            break;
        }
        // The Kbuild VFS entry points acquire the PAL descriptor gate.
        case FL_openat: {
            // Only user syscalls carry the ARM64 O_* bit layout. In-kernel
            // callers already use the PAL's internal open flags.
            unsigned flags = guest_open_flags((unsigned)x[2]);
            result = (int)x[0] == -100 ? liblinux_vfs_open((const char *)x[1], flags, x[3])
                                       : do_sys_open(x[0], (const char *)x[1], flags, x[3]);
            trace_scene_open(result, tid, state);
            break;
        }
        case FL_write:
            result = ksys_write(x[0], (const void *)x[1], x[2] > 0x7ffff000UL ? 0x7ffff000U : x[2]);
            break;
        case FL_lseek:
            result = ksys_lseek(x[0], x[1], x[2]);
            break;
        case FL_read:
            result =
                liblinux_vfs_read(x[0], (void *)x[1], x[2] > 0x7ffff000UL ? 0x7ffff000U : x[2]);
            break;
        case FL_close:
            result = liblinux_vfs_close(x[0]);
            break;
        case FL_statfs:
            result = ksys_statfs((const char *)x[0], (struct statfs *)x[1]);
            break;
        case FL_fstat:
            result = liblinux_vfs_fstat(x[0], (struct stat *)x[1]);
            break;
        case FL_statx: {
#ifdef FL_CORE_IMAGES
            extern _Thread_local int fl_install_statx;
            fl_install_statx = !strcmp(guest_domain(), "u:r:installs:s0");
#endif
            result = guest_statx(x[0], (const char *)x[1], x[2], x[3], (void *)x[4]);
#ifdef FL_CORE_IMAGES
            fl_install_statx = 0;
#endif
            if (!strcmp(guest_domain(), "u:r:installs:s0")) {
                static atomic_uint samples;
                unsigned sample = atomic_fetch_add(&samples, 1) + 1;
                if (sample <= 12)
                    LOG("FL_INSTALL_STATX sample=%u flags=%x mask=%x rc=%ld\n",
                        sample, (unsigned)x[2], (unsigned)x[3], result);
            }
            break;
        }
        case FL_newfstatat:
            result = liblinux_ksys_fstatat(x[0], (const char *)x[1], (struct stat *)x[2], x[3]);
            break;
        case FL_ioctl: {
            struct fl_trace trace = {state->sp, x[29], state->pc, ioctl_limit, ioctl_module};
            fl_trace_bind(&trace);
            result = ksys_ioctl(x[0], x[1], x[2]);
            fl_trace_bind(NULL);
#ifdef FL_CORE_IMAGES
            if ((unsigned)x[1] == 0x44384411u && !strcmp(guest_domain(), "u:r:composer_host:s0")) {
                static atomic_uint presents;
                unsigned seq = atomic_fetch_add(&presents, 1) + 1;
                if (seq <= 12 || !(seq & (seq - 1))) {
                    lock_guest();
                    uintptr_t base = vdi_policy_base(state->sp, x[29], trace_limit(state->sp), x[30]);
                    unsigned rc = vdi_policy_sample(base, seq);
                    unsigned level = 0;
                    if (base && (vdi_field(base, 0x1ff538, &level, 4) || level > 3))
                        level = 0;
                    unlock_guest();
                    LOG("FL_VDI_VALIDATE n=%u matched=%u stage=%u level=%u\n", seq, !!base, rc, level);
                }
            }
            unsigned codec_sample = binder_take_codec_error();
            if (codec_sample) {
                codec_watch_error(codec_sample, tid, state->sp, x[29]);
                char frames[2048] = {0};
                lock_guest();
                int rc = collect_frames(tid, state, frames, sizeof frames);
                unlock_guest();
                LOG("FL_CODEC_STACK pid=%d tid=%d n=%u unwind=%d\n", pid, tid, codec_sample, rc);
                for (char *f = frames, *end; (end = strchr(f, '\n')); f = end + 1) {
                    *end = 0;
                    LOG("FL_CODEC_FRAME n=%u %.150s\n", codec_sample, f);
                }
            }
            if (binder_take_player_reset())
                player_watch_reset(tid, state->sp, x[29], state->tpidr_el0);
#endif
            // A release without signal may be a failed composition. Record
            // only module-relative callers, never the command payload.
            if ((unsigned)x[1] == 0xc0304303u && !strcmp(guest_domain(), "u:r:composer_host:s0")) {
                static atomic_uint releases;
                unsigned seq = atomic_fetch_add(&releases, 1) + 1;
                char frames[2048];
                lock_guest();
                const char *stage = vdi_release_stage(state->sp, x[29], trace_limit(state->sp), x[21], x[24]);
                int rc = 0;
                if (seq <= 6) {
                    frames[0] = 0;
                    rc = collect_frames(tid, state, frames, sizeof frames);
                }
                unlock_guest();
                if (seq <= 6) {
                    LOG("FL_CMD_RELEASE pid=%d tid=%d seq=%u rc=%ld unwind=%d stage=%s\n", pid, tid, seq, result, rc, stage);
                    for (char *f = frames, *end; (end = strchr(f, '\n')); f = end + 1) {
                        *end = 0;
                        if (strstr(f, "composer") || strstr(f, "cmdlist"))
                            LOG("FL_CMD_FRAME seq=%u %.150s\n", seq, f);
                    }
                }
            }
            const char *kind = binder_take_hap_lookup();
            if (kind && !result) {
                char frames[2048] = {0};
                lock_guest();
                int rc = collect_frames(tid, state, frames, sizeof frames);
                LOG("FL_HAP_LOOKUP pid=%d tid=%d class=%s unwind=%d\n", pid, tid, kind, rc);
                for (char *frame_text = frames, *end; (end = strchr(frame_text, '\n')); frame_text = end + 1) {
                    *end = 0;
                    if (strstr(frame_text, "libappms.z.so") || strstr(frame_text, "libaccesstoken_sdk.z.so"))
                        LOG("FL_HAP_FRAME pid=%d tid=%d class=%s %s\n", pid, tid, kind, frame_text);
                }
                unlock_guest();
            }
            break;
        }
        case FL_sendfile:
        case FL_copy_file_range:
            GATE_LOCK();
            result = nr == FL_sendfile
                         ? fl_pal_sendfile(x[0], x[1], (long *)x[2], x[3])
                         : fl_pal_copy_file_range(x[0], (long *)x[1], x[2], (long *)x[3], x[4], x[5]);
            GATE_UNLOCK();
            break;
        case FL_readlinkat:
            GATE_LOCK();
            result = liblinux_pal_ksys_readlinkat((int)x[0], (const char *)x[1], (char *)x[2], x[3]);
            GATE_UNLOCK();
            break;
        case FL_getdents64:
            result = ksys_getdents64(x[0], (void *)x[1], x[2]);
            break;
        case FL_fsync:
            result = ksys_fsync(x[0]);
            break;
        case FL_symlinkat:
            if ((int)x[1] != -100)
                goto generic_call;
            result = ksys_symlink((const char *)x[0], (const char *)x[2]);
            break;
        case FL_mkdirat:
            if ((int)x[0] != -100)
                goto generic_call;
            result = ksys_mkdir((const char *)x[1], x[2]);
            break;
        case FL_unlinkat:
            if ((int)x[0] != -100 || (x[2] && x[2] != 0x200))
                goto generic_call;
            result = x[2] ? ksys_rmdir((const char *)x[1]) : ksys_unlink((const char *)x[1]);
            break;
        case FL_renameat:
            if ((int)x[0] != -100 || (int)x[2] != -100)
                goto generic_call;
            result = ksys_rename((const char *)x[1], (const char *)x[3]);
            break;
        case FL_faccessat:
            if ((int)x[0] != -100)
                goto generic_call;
            result = ksys_access((const char *)x[1], x[2]);
            break;
        case FL_brk:
        case FL_msync:
        case FL_madvise:
        case FL_mremap:
        case FL_mmap:
        case FL_munmap: {
            if (nr == FL_munmap && x[1] > (1UL << 30) && x[0] <= state->sp &&
                state->sp - x[0] < x[1])
                LOG("FL_LARGE_STACK_UNMAP pid=%d tid=%d bytes=%lu\n", pid, tid, x[1]);
            int timing = trace_spawn && nr == FL_madvise;
            int map_timing = trace_leader && nr == FL_mmap;
            zx_time_t queued_ns = (timing || map_timing) ? zx_clock_get_monotonic() : 0;
            GATE_LOCK();
            zx_time_t entered_ns = (timing || map_timing) ? zx_clock_get_monotonic() : 0;
            guest_vm_caller(tid, state->pc, x[30]);
            result = vm_call(nr, x);
            guest_vm_caller(0, 0, 0);
            if (web_launcher && (nr == FL_mmap || nr == FL_mprotect || nr == FL_madvise ||
                                 nr == FL_munmap) && (x[1] >= (1UL << 30) || result < 0 ||
                                 (nr == FL_mprotect && (x[2] & 4) && x[1] >= (1UL << 20)))) {
                static unsigned web_vm_count;
                if (++web_vm_count <= 20 || result < 0 || (nr == FL_mprotect && x[2] & 4))
                    LOG("FL_WEB_VM pid=%d nr=%ld addr=%lx len=%lx opt=%lx rc=%ld\n",
                        pid, nr, x[0], x[1], x[2], result);
            }
            if (storage_load.client && result >= 0) {
                if (nr == FL_mmap && !(x[3] & 32) && (x[2] & 4) &&
                    by_fd(x[4]) == storage_load.client) {
                    storage_load.text = result;
                    LOG("FL_STORAGE_CLIENT pid=%d text=mapped\n", pid);
                } else if (nr == FL_munmap && storage_load.text && storage_load.text - x[0] < x[1]) {
                    storage_load.text = 0;
                    LOG("FL_STORAGE_CLIENT pid=%d text=unmapped\n", pid);
                }
            }
            zx_time_t done_ns = (timing || map_timing) ? zx_clock_get_monotonic() : 0;
            if (map_timing) {
                long elapsed = done_ns - entered_ns;
                preload.maps++;
                preload.map_gate += entered_ns - queued_ns;
                if (x[3] & 32)
                    preload.map_anon += elapsed;
                else if (x[2] & 2)
                    preload.map_write += elapsed;
                else {
                    preload.map_read += elapsed;
                    // Separate initial loader mappings from subsequent
                    // segment replacements without retaining guest paths.
                    if (x[3] & 16) {
                        preload.map_fixed += elapsed;
                        if (result >= 0)
                            preload.bytes_fixed += x[1];
                    } else {
                        preload.map_reserve += elapsed;
                        if (result >= 0)
                            preload.bytes_reserve += x[1];
                    }
                }
                if (elapsed > preload.map_peak)
                    preload.map_peak = elapsed;
            }
            extern unsigned guest_discard_paths(void);
            unsigned paths = timing ? guest_discard_paths() : 0;
            if (nr == FL_madvise && result < 0) {
                // Only the selector and errno. Never log the guest range.
                static unsigned failures[16];
                static unsigned used;
                unsigned advice = x[2], j = 0;
                while (j < used && failures[j] != advice)
                    ++j;
                if (j == used && used < 16) {
                    failures[used++] = advice;
                    struct guest_vma_info view = {0};
                    int known = guest_vma_lookup(x[0] & 0x00ffffffffffffffUL, &view);
                    LOG("FL_ADVICE pid=%d op=%u rc=%ld mapped=%d file=%d shared=%d\n",
                        pid, advice, result, known, view.file, view.shared);
                }
            }
            if (nr == FL_brk && pid == 1 && x[0]) {
                static unsigned reports;
                if (reports++ < 6)
                    LOG("FL_BRK pid=1 accepted=%d bytes=%zu\n",
                        result == (long)x[0], guest_heap_bytes());
            }
            GATE_UNLOCK();
            if (timing && done_ns / 1000000 - spawn_ms >= 50) {
                static atomic_uint budget;
                if (atomic_fetch_add(&budget, 1) < 24)
                    LOG("FL_SPAWN_ADVICE pid=%d tid=%d op=%u bytes=%lu paths=%x before_ms=%ld wait_ms=%ld vm_ms=%ld rc=%ld\n",
                        pid, tid, (unsigned)x[2], x[1], paths,
                        (long)(queued_ns / 1000000 - spawn_ms), (long)((entered_ns - queued_ns) / 1000000),
                        (long)((done_ns - entered_ns) / 1000000), result);
            }
            break;
        }
        default:
        generic_call:
            GATE_LOCK();
            result = identity(nr, x);
            if (!result && (nr == FL_setpriority || nr == FL_setuid || nr == FL_setgid ||
                            nr == FL_setreuid || nr == FL_setregid || nr == FL_setresuid ||
                            nr == FL_setresgid || (nr == FL_prctl && x[0] == 15))) {
                if (nr == FL_prctl)
                    atomic_store(&proc_named[epoch - restricted], 1);
                if (nr != FL_prctl || tid == pid)
                    proc_publish(0);
            }
            if (result == -38)
                result = file_call(nr, x);
            if (nr == FL_writev || nr == FL_sendmsg) {
                const char *topic = take_bms_topic();
                if (topic)
                    trace_package_site(tid, state, topic);
            }
            GATE_UNLOCK();
        }
    syscall_completed:
        if (result == -38)
            result = fl_call(nr, x[0], x[1], x[2], x[3], x[4], x[5]);
        x = state->x;
        if (pidns_root && result > 0 &&
            (nr == FL_getpgid || nr == FL_getsid || nr == FL_setsid))
            result = fl_pidns_inner((int)result);
        if (tid == pid && trace_spawn && nr == FL_read) {
            static unsigned reads;
            ++reads;
            if (!(reads & (reads - 1))) {
                char name[16] = {0};
                GATE_LOCK();
                proc_task_comm(1, name);
                GATE_UNLOCK();
                if (!strcmp(name, "ei.hmos.browser"))
                    LOG("FL_WEB_READ pid=%d fd=%d size=%lu rc=%ld n=%u ms=%ld\n",
                        pid, (int)x[0], x[2], result, reads, sc_start_ms);
            }
        }
        if (web_launcher && (nr == FL_clone || nr == FL_listen || nr == FL_accept ||
            nr == FL_accept4 || nr == FL_recvmsg || nr == FL_sendmsg || nr == FL_unshare ||
            nr == FL_setns || nr == FL_chroot || nr == FL_execve || nr == FL_exit_group ||
            (result < 0 && (nr == FL_setuid || nr == FL_setgid || nr == FL_capset)))) {
            static atomic_uint web_events;
            unsigned n = atomic_fetch_add(&web_events, 1);
            if (n < 128 || nr == FL_clone)
                LOG("FL_WEB_SVC pid=%d nr=%ld arg=%x rc=%ld ms=%ld\n",pid,nr,
                    nr == FL_clone || nr == FL_unshare ? (unsigned)x[0] : 0, result, sc_start_ms);
        }
        if (nr == FL_mount && result < 0) {
            static atomic_uint mount_fail_n;
            unsigned n = atomic_fetch_add(&mount_fail_n, 1) + 1;
            if (n <= 4 || !(n & (n - 1)) || (n <= 80 && strcmp(exe_path, "/system/bin/appspawn"))) {
                char src[136] = "", type[48] = "", dst[136] = "";
                __arch_copy_from_user(src, (const void *)x[0], sizeof src - 1);
                __arch_copy_from_user(type, (const void *)x[2], sizeof type - 1);
                __arch_copy_from_user(dst, (const void *)x[1], sizeof dst - 1);
                src[sizeof src - 1] = 0;
                type[sizeof type - 1] = 0;
                dst[sizeof dst - 1] = 0;
                LOG("FL_MOUNT_FAIL pid=%d type=%.20s src=%.120s dst=%.120s flags=%lx rc=%ld admin=%d\n",
                    pid, type, src, dst, (unsigned long)x[3], result, guest_mount_capable());
            }
        }
        if ((nr == FL_execve || nr == FL_execveat) && result != 0) {
            static atomic_uint exec_fail_n;
            unsigned n = atomic_fetch_add(&exec_fail_n, 1) + 1;
            if (n <= 64 || !(n & (n - 1))) {
                char epath[136] = "";
                uintptr_t eptr = nr == FL_execve ? x[0] : x[1];
                if (eptr)
                    __arch_copy_from_user(epath, (const void *)eptr, sizeof epath - 1);
                epath[sizeof epath - 1] = 0;
                LOG("FL_EXEC_FAIL pid=%d tid=%d path=%.120s rc=%ld stage=%d\n",
                    pid, tid, epath, result, stage);
            }
        }
        proc_refresh();
        proc_io_result(epoch - restricted, nr, result);
        if (nr == FL_prctl && ((unsigned)x[0] == 0x70726f74 || (unsigned)x[0] == 0x53564d41)) {
            static atomic_uint counter[2][2];
            unsigned slot = (unsigned)x[0] == 0x53564d41;
            unsigned count = atomic_fetch_add(&counter[slot][result != 0], 1) + 1;
            if (trace_detector && !(count & (count - 1)))
                sample_spawn_runtime();
            if (count == 1 || (result && !(count & (count - 1))))
                LOG("FL_PRCTL_VM pid=%d op=%x rc=%ld samples=%u\n", pid, (unsigned)x[0], result, count);
        }
        if (nr == FL_prctl && (unsigned)x[0] == 0x6a6974) {
            // Sample each operation independently so repeated capability
            // probes cannot hide subsequent create/switch failures.
            static atomic_uint jit_samples[12][2];
            unsigned slot = x[1] <= 8 ? (unsigned)x[1] :
                            x[1] == 'E' ? 9 : x[1] == 'F' ? 10 : 11;
            if (atomic_fetch_add(&jit_samples[slot][result < 0], 1) < 2) {
                GATE_LOCK();
                uintptr_t off = 0, lo = 0, hi = 0;
                const char *module = trace_module(state->pc - 4, &off, &lo, &hi);
                LOG("FL_JIT_CALL pid=%d sub=%d rc=%ld module=%.80s offset=%lx\n",
                    pid, x[1] <= 255 ? (int)x[1] : -1, result, module ? module : "unknown", off);
                GATE_UNLOCK();
            }
        }
        if (nr == FL_prctl && (unsigned)x[0] == HM_PR_PRELINK && result < 0)
            LOG("FL_PRELINK pid=%d op=%lu rc=%ld\n", pid, x[1], result);
        if (result == -38 && nr == FL_prctl) {
            // Record the selector only. Separate frequent private extensions
            // from Linux task controls without exposing argument buffers.
            static atomic_uint seen[16];
            unsigned op = x[0];
            for (unsigned j = 0; op && j < 16; ++j) {
                unsigned previous = 0;
                if (atomic_compare_exchange_strong(&seen[j], &previous, op)) {
                    LOG("FL_PRCTL_GAP pid=%d op=%x\n", pid, op);
                    break;
                }
                if (previous == op)
                    break;
            }
        }
        if (nr == FL_fcntl && x[1] == 3 && result >= 0)
            result = guest_export_flags((unsigned)result);
        if (nr == FL_ppoll && x[1] > 1) {
            static atomic_uint multi_samples;
            if (atomic_fetch_add(&multi_samples, 1) < 2)
                LOG("FL_PPOLL pid=%d count=%lu rc=%ld\n", pid, x[1], result);
        }
        if (i < 150 && (tid == pid || result < 0) && (nr == FL_epoll_ctl || nr == FL_eventfd2 || nr == FL_epoll_pwait ||
                        ((nr == FL_read || nr == FL_write) && x[2] == 8)))
            LOG("FL_EVENT nr=%ld fd=%ld arg=%lx n=%lx result=%ld\n", nr, x[0], x[1], x[2], result);
        // Capture late failures as well as early boot. Log counts only at powers
        // of two, without the raw arguments (which can contain guest pointers).
        if (result == -38 && (unsigned long)nr < 512) {
            static atomic_uint missing[512];
            unsigned count = atomic_fetch_add_explicit(&missing[nr], 1, memory_order_relaxed) + 1;
            if (count && !(count & (count - 1)))
                LOG("FL_ABI_GAP nr=%ld pid=%d count=%u\n", nr, pid, count);
        }
        if (nr == FL_mkdirat && result == -EEXIST && !strcmp(exe_path, "/system/bin/appspawn")) {
            static atomic_uint existing;
            unsigned n = atomic_fetch_add_explicit(&existing, 1, memory_order_relaxed) + 1;
            if (!(n & (n - 1)))
                LOG("FL_SPAWN_MKDIR pid=%d rc=-17 samples=%u\n", pid, n);
        } else if (result == -10 && (nr == FL_wait4 || nr == FL_waitid)) {
            // A childless service may poll continuously. Retain the errno
            // and frequency without exposing guest output pointers.
            static atomic_uint empty_waits[2];
            unsigned n = atomic_fetch_add_explicit(&empty_waits[nr == FL_waitid], 1, memory_order_relaxed) + 1;
            if (n && !(n & (n - 1)))
                LOG("FL_WAIT_EMPTY nr=%ld pid=%d rc=-10 samples=%u\n", nr, pid, n);
        } else if (i < 650 && result < 0 && (nr != FL_prctl || x[0] < 100) && nr != FL_clock_gettime &&
            nr != FL_writev && nr != FL_connect && nr != FL_futex && nr != FL_openat &&
            nr != FL_madvise && nr != FL_readlinkat) {
            // Loaders routinely probe absent paths. Keep the first two
            // misses per operation and preserve every other error class.
            static atomic_uint absent[2];
            if (result != -ENOENT || (nr != FL_faccessat && nr != FL_newfstatat) ||
                atomic_fetch_add_explicit(&absent[nr == FL_newfstatat], 1,
                                          memory_order_relaxed) < 2)
                LOG("FL_SVC %ld pid=%d a=%lx b=%lx -> %ld\n", nr, pid, x[0], x[1], result);
        }
#ifdef FL_CORE_IMAGES
        if (nr == FL_readlinkat && result == -2 &&
            !strcmp(guest_domain(), "u:r:hwstartupguide_hap:s0"))
            player_watch_path(tid, state->sp, x[29]);
        // Sample the rendering caller before returning from the diagnostic
        // write. Keep the two traces separate from HDI ioctl sampling.
        if (nr == FL_write && result >= 32 && result <= 352 &&
            !strcmp(guest_domain(), "u:r:render_service:s0")) {
            char tag[353];
            if (!__arch_copy_from_user(tag, (const void *)x[1], result)) {
                tag[result] = 0;
                int raster = !strncmp(tag, "FL_RASTER ", 10);
                int swap = !strncmp(tag, "FL_EGL_WINDOW ", 14) && strstr(tag, " content n=");
                static _Atomic unsigned guide_import;
                if (!strncmp(tag, "FL_EGL_WINDOW ", 14) && strstr(tag, " native yuv 2560x1440 "))
                    atomic_store_explicit(&guide_import, 1, memory_order_relaxed);
                if (raster || swap) {
                    static _Thread_local unsigned samples[3];
                    unsigned kind = swap ? 2 : !!strstr(tag, " draw=");
                    unsigned n = ++samples[kind];
                    // The boot movie can exhaust a single sampling budget before
                    // SceneBoard starts. Keep the first eight color draws per phase
                    // plus the immediate offscreen, clear and swap sequence.
                    static _Thread_local unsigned color_pairs[3], follow;
                    unsigned phase = atomic_load_explicit(&guide_import, memory_order_relaxed)
                        ? 2 : (zx_clock_get_monotonic() >= 120000000000LL);
                    int paired = follow != 0;
                    if (paired)
                        --follow;
                    static _Thread_local unsigned black_clears;
                    int black_sample = 0;
                    if (kind == 0 && strstr(tag, "fb=" FB_TAG " ") && strstr(tag, " rgb=0 a=1 ") &&
                        strstr(tag, "clear_a_bits=3f800000")) {
                        unsigned bc = ++black_clears;
                        black_sample = bc <= 128 || !(bc & 7);
                    }
                    const char *lit = kind == 1 && color_pairs[phase] < 8 &&
                        strstr(tag, " fb=" FB_TAG " ") && strstr(tag, " fragments=" FB_FRAGMENTS " ")
                        ? strstr(tag, " lit=") : NULL;
                    if (lit && lit[5] >= '1' && lit[5] <= '9') {
                        ++color_pairs[phase];
                        follow = 4;
                    }
                    if (paired || follow || black_sample || n <= 2 || !(n & (n - 1))) {
                        char stack[4096] = {0};
                        // Guest raster counters can skip events after throttling.
                        // Record the guest sequence separately from the unwind key.
                        const char *key = kind == 2 ? " content n=" :
                                          kind ? " draw=" : " clear=";
                        const char *seq = strstr(tag, key);
                        unsigned serial = 0;
                        if (seq) {
                            seq += strlen(key);
                            while (*seq >= '0' && *seq <= '9')
                                serial = serial * 10 + (*seq++ - '0');
                        }
                        LOG("FL_DRAW_CONTEXT tid=%d kind=%u n=%u seq=%u phase=%u ms=%ld\n",
                            tid, kind, n, serial, phase, (long)(zx_clock_get_monotonic() / 1000000));
                        lock_guest();
                        collect_frames(tid, state, stack, sizeof stack);
                        if (raster)
                            rs_cache_trace(tid, kind, n, state->sp, state->x[29]);
                        unlock_guest();
                        for (char *f = stack, *end; (end = strchr(f, '\n')); f = end + 1) {
                            *end = 0;
                            if (strstr(f, "render_service") || strstr(f, "rosen") || strstr(f, "skia") ||
                                strstr(f, "2d_graphics"))
                                LOG("FL_DRAW_CALL tid=%d kind=%u n=%u %.120s\n", tid, kind, n, f);
                        }
                    }
                }
            }
        }
        if (nr == FL_ioctl || nr == FL_write || nr == FL_writev || nr == FL_pwrite64) {
            extern unsigned guest_take_panel_request(void);
            unsigned request = guest_take_panel_request();
            if (request) {
                char frames[2048] = {0};
                lock_guest();
                int unwind = collect_frames(tid, state, frames, sizeof frames);
                unlock_guest();
                LOG("FL_PANEL_STACK pid=%d tid=%d request=%u unwind=%d\n", pid, tid, request, unwind);
                for (char *f = frames, *end; (end = strchr(f, '\n')); f = end + 1) {
                    *end = 0;
                    LOG("FL_PANEL_FRAME pid=%d tid=%d %.145s\n", pid, tid, f);
                }
            }
        }
        if (nr == FL_ioctl || nr == FL_writev || nr == FL_sendto || result < 0) {
            unsigned phase = binder_display_sample(nr == FL_ioctl);
            if (phase) {
                char frames[2048] = {0};
                lock_guest();
                collect_frames(tid, state, frames, sizeof frames);
                unlock_guest();
                LOG("FL_RS_CALL tid=%d phase=%x nr=%ld rc=%ld ms=%llu\n", tid, phase, nr, result,
                    (unsigned long long)(zx_clock_get_monotonic() / 1000000));
                for (char *f = frames, *end; (end = strchr(f, '\n')); f = end + 1) {
                    *end = 0;
                    if (strstr(f, "composer") || strstr(f, "render_service") || strstr(f, "libhdi"))
                        LOG("FL_RS_FRAME tid=%d phase=%x %.125s\n", tid, phase, f);
                }
            }
        }
#endif
        // composer_host socket exit trace: FL_SVC excludes connect/writev and
        // caps at 650/pid, so hilog lazy-connect socket/connect/writev results
        // were invisible. Bounded passive trace (240 lines per boot).
        extern int file_fd_socket_meta(int fd);
        if (!strcmp(guest_domain(), "u:r:composer_host:s0")) {
            int meta = (nr == FL_write || nr == FL_writev || nr == FL_read) ? file_fd_socket_meta((int)x[0]) : -1;
            if ((nr >= 198 && nr <= 212) || meta >= 0) {
                static atomic_uint comp_svc_budget;
                unsigned b = atomic_fetch_add_explicit(&comp_svc_budget, 1, memory_order_relaxed);
                if (b < 240) {
                    unsigned knd = (unsigned)meta & 255u;
                    unsigned conn = meta >= 0 && (meta & (1u << 8));
                    unsigned chlog = meta >= 0 && (meta & (1u << 16));
                    LOG("FL_COMP_SVC nr=%ld a0=%lx a1=%lx a2=%lx rc=%ld kind=%u conn=%u chlog=%u\n",
                        nr, x[0], x[1], x[2], result, knd, conn, chlog);
                }
            }
        }
        if (measure_render) {
            static atomic_uint delayed;
            long dt = (zx_clock_get_monotonic() - sc_start_ns) / 1000000;
            zx_info_task_runtime_t after;
            if (dt >= 75 && atomic_fetch_add(&delayed, 1) < 32 &&
                !zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME,
                                    &after, sizeof after, NULL, NULL)) {
#define RS_US(field) (after.field >= io_before.field ? (long)((after.field - io_before.field) / 1000) : -1L)
                LOG("FL_RS_IO pid=%d tid=%d nr=%ld start_ms=%ld dt_ms=%ld gate_us=%ld cpu_us=%ld "
                    "queue_us=%ld fault_us=%ld lock_us=%ld err=%ld\n",
                    pid, tid, nr, sc_start_ms, dt, io_gate_ns / 1000, RS_US(cpu_time),
                    RS_US(queue_time), RS_US(page_fault_time), RS_US(lock_contention_time),
                    result < 0 ? result : 0L);
#undef RS_US
            }
        }
        // Aggregate installer syscall wall time across workers, including
        // gate contention. No filenames, signature payloads or guest pointers.
        if (watch_install && nr == FL_ioctl && !strcmp(guest_domain(), "u:r:installs:s0")) {
            unsigned cmd = (unsigned)x[1];
            int k = cmd == 0x80086601U ? 0 : cmd == 0x408066c8U ? 1 : cmd == 0x40806685U ? 2 : -1;
            if (k >= 0) {
                static atomic_ulong elapsed[3];
                static atomic_uint counts[3], errors[3];
                unsigned long us = (zx_clock_get_monotonic() - sc_start_ns) / 1000;
                unsigned long sum = atomic_fetch_add(&elapsed[k], us) + us;
                if (result < 0)
                    atomic_fetch_add(&errors[k], 1);
                unsigned n = atomic_fetch_add(&counts[k], 1) + 1;
                if (!(n & (n - 1)) || !(n % 512))
                    LOG("FL_INSTALL_IOCTL pid=%d cmd=%x n=%u errors=%u total_us=%lu ms=%ld\n",
                        pid, cmd, n, atomic_load(&errors[k]), sum, sc_start_ms);
            }
        }
        if (trace_spawn) {
            static atomic_uint slow;
            long done_ns = zx_clock_get_monotonic();
            long dt = done_ns / 1000000 - spawn_ms;
            if (trace_leader) {
                long elapsed = done_ns - spawn_ns;
                preload.svc += elapsed;
                if (spawn_phase) {
                    ++phase_calls;
                    if (elapsed > phase_peak) {
                        phase_peak = elapsed;
                        peak_nr = nr;
                    }
                    switch (nr) {
                    case FL_mount: ++phase_mounts; break;
                    case FL_mkdirat: case FL_openat: case FL_close: case FL_read:
                    case FL_pread64: case FL_fstat: case FL_newfstatat: case FL_statx:
                    case FL_faccessat: case FL_readlinkat:
                        phase_fs += elapsed; break;
                    }
                    // Retain an intermediate mount checkpoint if the parent
                    // kills a child before pivot_root. Keep logging bounded.
                    int end = spawn_phase >= 2 && nr == FL_write && x[2] == 4 && result == 4;
                    int next = end ? 0 :
                        nr == FL_unshare && spawn_phase == 1 ? 2 :
                        nr == FL_mount && phase_mounts == 64 && spawn_phase <= 2 ? 3 :
                        (nr == FL_pivot_root || nr == FL_chroot) && spawn_phase < 4 ? 4 :
                        spawn_phase;
                    if (next != spawn_phase) {
                        struct liblinux_tcb_time now = {0};
                        int valid = !liblinux_pal_get_task_sched_time(&now);
                        int delta = valid && spawn_clock && now.runtime >= spawn_before.runtime &&
                                    now.ready >= spawn_before.ready;
                        LOG("FL_SPAWN_PHASE pid=%d stage=%d nr=%ld ms=%ld calls=%u mounts=%u "
                            "wall_us=%ld guest_us=%ld svc_us=%ld fs_us=%ld peak_nr=%ld "
                            "peak_us=%ld cpu_us=%ld ready_us=%ld\n",
                            pid, spawn_phase, nr, done_ns / 1000000, phase_calls, phase_mounts,
                            (done_ns - phase_start) / 1000, (preload.guest - phase_guest) / 1000,
                            (preload.svc - phase_svc) / 1000, phase_fs / 1000, peak_nr, phase_peak / 1000,
                            delta ? (long)(now.runtime - spawn_before.runtime) / 1000 : -1L,
                            delta ? (long)(now.ready - spawn_before.ready) / 1000 : -1L);
                        spawn_phase = next;
                        spawn_before = now;
                        spawn_clock = valid;
                        phase_guest = preload.guest;
                        phase_svc = preload.svc;
                        phase_calls = phase_mounts = 0;
                        phase_fs = phase_peak = 0;
                        peak_nr = -1;
                        phase_start = done_ns;
                    }
                }
                switch (nr) {
                case FL_openat: preload.open += elapsed; break;
                case FL_read: case FL_pread64:
                    preload.read += elapsed;
                    if (result > 0)
                        preload.bytes_read += (uint64_t)result;
                    if (x[2] < 16384)
                        preload.read_small += elapsed;
                    else
                        preload.read_bulk += elapsed;
                    break;
                case FL_close: preload.close += elapsed; break;
                case FL_fstat: case FL_newfstatat: case FL_statx: case FL_faccessat:
                    preload.stat += elapsed; break;
                case FL_mmap: preload.mmap += elapsed; break;
                case FL_munmap: preload.unmap += elapsed; break;
                case FL_mprotect: preload.protect += elapsed; break;
                case FL_prctl: preload.prctl += elapsed; break;
                case FL_wait4: preload.wait += elapsed; break;
                }
                if (((nr == FL_exit || nr == FL_exit_group) && i >= 1024) ||
                    (nr == FL_wait4 && dt >= 1000)) {
                    LOG("FL_SPAWN_MAP pid=%d calls=%u gate_ms=%ld anon_ms=%ld file_w_ms=%ld file_nonw_ms=%ld peak_us=%ld\n",
                        pid, preload.maps, preload.map_gate / 1000000, preload.map_anon / 1000000,
                        preload.map_write / 1000000, preload.map_read / 1000000, preload.map_peak / 1000);
                    LOG("FL_SPAWN_LOADER pid=%d nonfixed_ms=%ld nonfixed_bytes=%lu fixed_ms=%ld "
                        "fixed_bytes=%lu short_ms=%ld bulk_ms=%ld read_bytes=%lu\n",
                        pid, preload.map_reserve / 1000000, (unsigned long)preload.bytes_reserve,
                        preload.map_fixed / 1000000, (unsigned long)preload.bytes_fixed,
                        preload.read_small / 1000000, preload.read_bulk / 1000000,
                        (unsigned long)preload.bytes_read);
                    LOG("FL_SPAWN_PROFILE pid=%d calls=%lu nr=%ld ms=%ld wall_ms=%ld guest_ms=%ld "
                        "svc_ms=%ld open_ms=%ld read_ms=%ld close_ms=%ld stat_ms=%ld map_ms=%ld "
                        "unmap_ms=%ld protect_ms=%ld prctl_ms=%ld wait4_ms=%ld\n",
                        pid, i + 1, nr, done_ns / 1000000, (done_ns - preload.entered) / 1000000,
                        preload.guest / 1000000, preload.svc / 1000000, preload.open / 1000000,
                        preload.read / 1000000, preload.close / 1000000, preload.stat / 1000000,
                        preload.mmap / 1000000, preload.unmap / 1000000, preload.protect / 1000000,
                        preload.prctl / 1000000, preload.wait / 1000000);
                }
                if (nr == FL_madvise) {
                    atomic_fetch_add(&spawn_advice_count, 1);
                    atomic_fetch_add(&spawn_advice_ms, dt);
                }
                atomic_store(&spawn_start_ms, 0);
            }
            if (measure_io && dt >= 100) {
                static _Thread_local unsigned delayed_io;
                zx_info_task_runtime_t after;
                if (delayed_io < 32 && !zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME,
                                                           &after, sizeof after, NULL, NULL)) {
                    ++delayed_io;
#define SPAWN_US(field) (after.field >= io_before.field ? (long)((after.field - io_before.field) / 1000) : -1L)
                    LOG("FL_SPAWN_IO_TIME pid=%d nr=%ld start_ms=%ld dt_ms=%ld gate_us=%ld cpu_us=%ld "
                        "queue_us=%ld fault_us=%ld lock_us=%ld\n",
                        pid, nr, spawn_ms, dt, io_gate_ns / 1000, SPAWN_US(cpu_time),
                        SPAWN_US(queue_time), SPAWN_US(page_fault_time), SPAWN_US(lock_contention_time));
#undef SPAWN_US
                }
            }
            // Capture the completed call itself. Periodic samples miss short
            // waits and may still show an already completed syscall.
            if (trace_leader && dt >= 250 && (nr == FL_futex || nr == FL_ioctl)) {
                static unsigned waits;
                if (waits < 48) {
                    unsigned seq = ++waits;
                    char frames[16][128];
                    unsigned count = 0;
                    if (gate_trylock()) {
                        struct watch_regs regs = {.sp = state->sp, .pc = state->pc, .lr = x[30],
                                                  .fp = x[29], .valid = 1};
                        count = watch_unwind(&regs, 16, frames);
                        GATE_UNLOCK();
                    }
                    LOG("FL_MAIN_WAIT pid=%d seq=%u nr=%ld start_ms=%ld dt_ms=%ld rc=%ld frames=%u\n",
                        pid, seq, nr, spawn_ms, dt, result, count);
                    for (unsigned k = 0; k < count; ++k)
                        LOG("FL_MAIN_FRAME pid=%d seq=%u #%u %.100s\n", pid, seq, k, frames[k]);
                }
            }
            if (dt >= 1000 && atomic_fetch_add(&slow, 1) < 128)
                LOG("FL_SPAWN_SLOW pid=%d tid=%d nr=%ld dt_ms=%ld rc=%ld\n", pid, tid, nr, dt, result);
        }
        // arm64 has no native poll syscall (only ppoll=73); 22 is epoll_pwait.
        // Keep a separate small post-650 budget for listener poll/accept errors.
        if (i >= 650 && result < 0 &&
            (nr == FL_ppoll || nr == FL_accept || nr == FL_accept4)) {
            static atomic_uint late_neg[3];
            unsigned slot = nr == FL_ppoll ? 0 : nr == FL_accept ? 1 : 2;
            unsigned n = atomic_fetch_add_explicit(&late_neg[slot], 1, memory_order_relaxed);
            if (n < 32)
                LOG("FL_SVC %ld pid=%d a=%lx b=%lx -> %ld\n", nr, pid, x[0], x[1], result);
        }
        if ((nr == FL_exit || nr == FL_exit_group) && tid == pid && (x[0] & 255) &&
            !strcmp(guest_domain(), "u:r:installs:s0")) {
            // The fork child can terminate via SYS_exit before exec. Report
            // only call numbers and errno, never arguments or pointer returns.
            for (unsigned long j = i > 16 ? i - 16 : 0; j < i; ++j) {
                struct history h = history[j % 32];
                LOG("FL_INSTALL_EXIT pid=%d back=%lu nr=%ld err=%ld\n", pid, i - j,
                    h.nr, h.rc < 0 && h.rc >= -4095 ? -h.rc : 0L);
            }
        }
        if (nr == FL_exit_group) {
            log_exit_site(nr, tid, (long)x[0], state);
            if (tid != pid || !strcmp(guest_domain(), "u:r:render_service:s0") ||
                !strcmp(guest_domain(), "u:r:hwstartupguide_hap:s0"))
                hilog_dump_exit_tail((unsigned)pid, (unsigned)tid);
            int app_exit = !exec_completed && fl_spawn_app_image();
            if (app_exit) {
                LOG("FL_APP_EXIT pid=%d tid=%d code=%d status=%u ms=%ld\n", pid, tid,
                    (int)x[0], (unsigned)x[0] & 255, (long)(zx_clock_get_monotonic() / 1000000));
                if ((int)x[0] != 0)
                    fl_spawn_app_errors(pid, tid);
            } else if (x[0] != 0 && !exec_completed) {
                static unsigned preexec_exit_n;
                unsigned en = ++preexec_exit_n;
                if (en <= 32 || !(en & (en - 1)))
                    LOG("FL_PREEXEC_EXIT pid=%d code=%ld comm=%s\n", pid, (long)x[0],
                        exe_path ? exe_path : "?");
            }
            static unsigned normal_hap_exits;
            int normal_hap_exit = !strcmp(guest_domain(), "u:r:normal_hap:s0") &&
                                  ++normal_hap_exits <= 32;
            if ((app_exit && (int)x[0] != 0) ||
                normal_hap_exit ||
                !strcmp(guest_domain(), "u:r:render_service:s0") ||
                !strcmp(guest_domain(), "u:r:distributeddata:s0") ||
                !strcmp(guest_domain(), "u:r:accountmgr:s0") ||
                !strcmp(guest_domain(), "u:r:app_domain_verify_agent:s0") ||
                !strcmp(guest_domain(), "u:r:foundation:s0")) {
                // Do not wait for another thread during process teardown.
                if (gate_trylock()) {
                    char frames[2048] = {0};
                    int rc = collect_frames(tid, state, frames, sizeof frames);
                    if (app_exit) {
                        // _exit is often a leaf syscall. Its caller can be in
                        // LR rather than in the first saved frame.
                        uintptr_t off = 0, lo = 0, hi = 0;
                        uintptr_t lr = state->x[30] & 0x00ffffffffffffffUL;
                        const char *module = lr >= 4 ? trace_module(lr - 4, &off, &lo, &hi) : NULL;
                        LOG("FL_APP_EXIT_SITE pid=%d tid=%d module=%.80s offset=%lx\n",
                            pid, tid, module ? module : "unknown", off);
                    }
                    GATE_UNLOCK();
                    LOG("FL_SERVICE_EXIT pid=%d tid=%d unwind=%d\n", pid, tid, rc);
                    for (char *frame_text = frames, *end; (end = strchr(frame_text, '\n')); frame_text = end + 1) {
                        *end = 0;
                        LOG("FL_SERVICE_FRAME pid=%d tid=%d %s\n", pid, tid, frame_text);
                    }
                }
                for (unsigned j = 0; j < 32; ++j) {
                    struct history h = history[(i + j) % 32];
                    if (h.nr == FL_epoll_ctl || h.nr == FL_epoll_pwait ||
                        h.nr == FL_eventfd2 || h.nr == FL_close)
                        LOG("FL_SERVICE_EVENT pid=%d tid=%d nr=%ld rc=%ld\n", pid, tid, h.nr, h.rc);
                }
            }
            LOG("FL_EXIT_TID pid=%d tid=%d code=%ld\n", pid, tid, (long)x[0]);
            GATE_LOCK();
            exit_guest_locked(0, x[0]);
        }
        if (nr == FL_exit) {
            // Single-threaded exit(2) must carry the guest status to the parent;
            // returning from main would lose x0 and report status 0. When other
            // threads remain, retire only this Zircon thread after cleanup.
            if (tid == pid) {
                log_exit_site(nr, tid, (long)x[0], state);
                if (!secondary_tasks_busy()) {
                    GATE_LOCK();
                    exit_guest_locked(0, x[0]);
                    GATE_UNLOCK();
                }
                finish_run(&resources);
                memset(&resources, 0, sizeof resources);
                zx_thread_exit();
            }
        thread_exit:
            return 0;
        }
        atomic_store_explicit(&fl_sc_ring[sc_slot].t1, zx_clock_get_monotonic() / 1000000, memory_order_relaxed);
        atomic_store_explicit(&fl_sc_ring[sc_slot].rc, result, memory_order_relaxed);
        atomic_store_explicit(&fl_sc_ring[sc_slot].done, 1, memory_order_relaxed);
        history[i % 32] = (struct history){nr, x[0], x[1], x[2], x[3], result,
                                         state->pc, x[30], x[29], state->sp};
        x[0] = result;
    }
}

void unlock_guest(void) { GATE_UNLOCK(); }
void guest_socket_sigpipe(void) { (void)send_thread_signal(pid, fl_signal_reader(), 13); }
void lock_guest(void) { GATE_LOCK(); }
int guest_supplementary_group(unsigned gid) {
    for (unsigned i = 0; i < cred.count; ++i)
        if (cred.groups[i] == gid)
            return 1;
    return 0;
}
unsigned guest_real_uid(void) { return cred.ruid; }
// Called by PID 1's registry without the syscall gate. Reaping clears the
// shared owner before the PID can be reserved with a different generation.
int guest_directory_child(unsigned child, unsigned generation, unsigned uid) {
    return pid == 1 && child > 1 && child < FL_PID_LIMIT && generation &&
           fl_session_generation(child) == generation && task_real_uid(child) == uid &&
           oom_slots && oom_slots[child].uid == uid &&
           fl_session_generation(child) == generation;
}
void guest_ids(unsigned *p, unsigned *u, unsigned *g) {
    *p = pid;
    *u = cred.uid;
    *g = cred.gid;
}

int guest_net_capable(unsigned cap) { return (cap == 11 || cap == 12) && (cred.effective & (1UL << cap)); }
int guest_fowner_capable(void) { return !!(cred.effective & (1UL << 3)); }
int guest_pressure_capable(void) { return !!(cred.effective & (1UL << 24)); }
int guest_chroot_capable(void) { return !!(cred.effective & (1UL << 18)); }
int guest_mount_capable(void) { return !!(cred.effective & (1UL << 21)); }

// Called from the descriptor operations while holding gate.
unsigned guest_nofile_limit(void) {
    return limits[R_NOFILE][0] < FL_NOFILE_MAX ? (unsigned)limits[R_NOFILE][0] : FL_NOFILE_MAX;
}
int guest_files_shared(void) {
    unsigned live = 0;
    for (unsigned i = 0; i < FL_THREAD_SLOTS; ++i)
        if (signals[i].live && ++live > 1)
            return 1;
    return 0;
}
