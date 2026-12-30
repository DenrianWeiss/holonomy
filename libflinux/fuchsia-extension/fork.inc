// Snapshot only guest regions, never the supervisor or its startup handles.
// Parameter VMOs remain shared until unmap or exec. The child retains
// its original restricted view for nested forks after domain transitions.
#include <zircon/syscalls/object.h>
#include <liblinux/terminal.h>
#include "hub.h"
#include "encaps.h"
int debug_pseudo_start(void);
int debug_pseudo_fork_send(zx_handle_t channel);
int debug_pseudo_fork_receive(zx_handle_t channel);
int pty_fork_snapshot(zx_handle_t channel, unsigned *count_out);
int pty_fork_inherit(zx_handle_t channel, unsigned count);
void fifo_fork_finish(int launched);
void fifo_fork_resume(void);
int sb_snapshot_extra_fds(zx_handle_t channel, unsigned *count);
int sb_inherit_extra_fds(zx_handle_t channel, unsigned count);
int fb34_snapshot(zx_handle_t channel, unsigned *count);
int fb34_inherit(zx_handle_t channel, unsigned count, unsigned child_pid);
#include "sandbox-bind-preexec.h"
#include "clone-flags.inc"
// Leave space below the initial argument block for musl's stack guard.
// Huawei hm-verif-kernel/sysmgr/include/intapi/process/process_rlimit.h
// STACK_RLIMIT_DEFAULT, plus the separate initial arguments/guard allowance.
#define STACK_LIMIT (8UL * 1024 * 1024)
#define STACK_SIZE (STACK_LIMIT + 128UL * 1024)
static zx_handle_t stack_region, stack_vmo, runner_vmo, next_vdso;
static unsigned char *stack;
// The main stack occupies the top of its own VMAR. A later setrlimit()
// affects the next exec, not these mappings. Keep the actual mapped range
// so pthread_getattr_np need not enumerate every Zircon VMA once per page.
static uintptr_t stack_floor;
size_t guest_stack_left(uintptr_t addr) {
    uintptr_t top = (uintptr_t)stack + STACK_SIZE;
    return stack_floor && addr >= stack_floor && addr < top ? top - addr : 0;
}
// The initial stack holds contiguous argv strings followed by the environment.
// Keep the exec boundary across fork, even when the guest changes argv[0].
enum { ARG_SPACE = HUB_ARG_SPACE, ARG_OFFSET = STACK_SIZE - 544 - ARG_SPACE };
static size_t argv_bytes;
long guest_cmdline(void *out, size_t count, size_t offset) {
    if (offset >= argv_bytes || !count)
        return 0;
    if (!stack || argv_bytes > ARG_SPACE)
        return -14;
    if (count > argv_bytes - offset)
        count = argv_bytes - offset;
    if (__arch_copy_from_user(out, stack + ARG_OFFSET + offset, count))
        return -14;
    return count;
}
#include <liblinux/ledger.h>
#define FL_MLOCK_LIMIT (8UL << 20)
static struct fl_mlock_budget locked = {.limit = FL_MLOCK_LIMIT};
static int pid = 1;
static int pidns_root;
unsigned fl_netns_id(void) { return fl_session_netns(); }
int fl_private_netns(void) { return fl_netns_id() != 0; }
#include "task-limits.inc"
#include "rusage.inc"
// Unlike credentials, no_new_privs is per guest task and irreversible. The
// supervisor thread keeps it across exec. Clones copy the calling task's bit.
static _Thread_local unsigned no_new_privs;
#include "filter-state.inc"
#include "native.h"
static int pgid = 1, session_id = 1;
static zx_handle_t signal_receiver;
#include "child-table.inc"
#include "oom-process.inc"
static zx_handle_t hub;
int launch_fork(zx_handle_t, zx_handle_t, zx_handle_t, zx_handle_t, zx_handle_t, zx_handle_t *);
#include "fork-map-time.h"
#include "fork-disk.inc"
// ARM64 kernel sigaction, not the larger user-space libc structure.
struct guest_action {
    uint64_t handler, flags, restorer, mask;
};
static struct guest_action dispositions[64];
static atomic_uint barrier_registered;
#include <stdlib.h>
#include "mapping-snapshot.inc"
void guest_ffrt_fork_probe(unsigned, const struct snapshot_storage *, size_t);
#include "prelink-fork.h"
#include "fork-batch.h"
#include "fork-template.inc"
#include "prelink-layout.h"

void snapshot_private_index_begin(void);
void snapshot_private_index_end(void);
static void snapshot_pm_guard_cleanup(int *p) {
    (void)p;
    snapshot_private_index_end();
}
static struct {
    int64_t maps, idx, loop, vmo, copy, dir, fd;
    unsigned scoped;
} snap_part;

struct fork_map_pool {
    struct segment *all;
    struct fork_map_ref *refs;
    unsigned char *shared;
    zx_handle_t cow, cow_exec;
};
static void fork_map_pool_close(struct fork_map_pool *p) {
    if (p->cow)
        zx_handle_close(p->cow);
    if (p->cow_exec)
        zx_handle_close(p->cow_exec);
    free(p->all);
    free(p->refs);
    free(p->shared);
    p->all = NULL;
    p->refs = NULL;
    p->shared = NULL;
    p->cow = 0;
    p->cow_exec = 0;
}

// Keep the same vacant layout for init's producer and all of its consumers.
// An empty VMAR costs no VMO pages. Closing the last handle leaves the parent
// reservation in place, just as for the launcher's vDSO VMAR.
static void init_prelink_windows(zx_info_vmar_t *areas) {
    static zx_info_vmar_t windows[2];
    if (pid != 1 || strcmp(exe_path, "/system/bin/init")) {
        memset(areas, 0, sizeof windows);
        return;
    }
    for (unsigned i = 0; i < 2; ++i) {
        if (windows[i].len)
            continue;
        zx_handle_t guard;
        uintptr_t address;
        size_t size = i ? FL_LOADER_WINDOW : FL_ARENA_MAX;
        if (!zx_vmar_allocate(zx_vmar_root_self(), CAN, 0, size, &guard, &address)) {
            windows[i] = (zx_info_vmar_t){.base = address, .len = size};
            zx_handle_close(guard);
        }
    }
    memcpy(areas, windows, sizeof windows);
}
struct snapshot {
    zx_info_vmar_t areas[FL_FORK_REGIONS];
    char executable[512], label[128], directory[512];
    struct guest_roots roots;
    uint64_t native, first_caller;
    int spawner;
    size_t cursor;
    struct guest_action actions[64];
    struct guest_identity identity;
    struct encaps_state encaps;
    struct filter_image filter;
    zx_restricted_state_t regs;
    struct simd fp;
    struct image init, ld;
    int pid, pgid, session_id;
    uint64_t mask;
    unsigned long affinity;
    unsigned barrier;
    uintptr_t block_page, clear_tid, set_tid;
    struct fl_altstack alternate;
    uint64_t limits[R_COUNT][2];
    unsigned count, dirs, pair_fds, pty_fds, extra_fds, anon_fds;
    size_t dir_offset, heap_bytes, argv_bytes, vma_bytes;
};
// launcher.c reads only the region array before mapping the child.
_Static_assert(offsetof(struct snapshot, areas) == 0 &&
               sizeof(((struct snapshot *)0)->areas) == FL_FORK_REGIONS * sizeof(zx_info_vmar_t),
               "launcher requires VMAR records at offset zero");
static int new_stack(void) {
    uintptr_t p, mapping;
    // As on Linux, setrlimit does not unmap the current stack. A smaller
    // soft limit constrains the next exec, preserving its argument area.
    size_t len = UP(limits[R_STACK][0]) + (STACK_SIZE - STACK_LIMIT);
    if (len > STACK_SIZE)
        return 1;
    TRY(zx_vmar_allocate(zx_vmar_root_self(), CAN, 0, STACK_SIZE, &stack_region, &p));
    TRY(zx_vmo_create(STACK_SIZE, 0, &stack_vmo));
    TRY(zx_vmar_map(stack_region, ZX_VM_SPECIFIC | ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    STACK_SIZE - len, stack_vmo, STACK_SIZE - len, len, &mapping));
    stack = (void *)p;
    stack_floor = mapping;
    return 0;
}
static uintptr_t fork_clear_tid, fork_set_tid;
static int snapshot_guest(int next_pid, zx_handle_t *snapshot_handle, zx_handle_t channel, struct image init, struct image ld,
                          zx_restricted_state_t *state, struct simd *fp, uintptr_t child_sp,
                          uint32_t clone_flags) {
    static struct snapshot snap;
    int pm_guard __attribute__((cleanup(snapshot_pm_guard_cleanup))) = 0;
    (void)pm_guard;
    memset(&snap_part, 0, sizeof snap_part);
    if (!exe_path || strlen(exe_path) >= sizeof snap.executable)
        return 1;
    strcpy(snap.executable, exe_path);
    init_prelink_windows(&snap.areas[FL_FORK_RELRO]);
    snap.argv_bytes = argv_bytes;
    snapshot_fs_context(snap.label, snap.directory);
    snapshot_roots(&snap.roots);
    snap.native = native_id();
    snap.first_caller = native_first_id();
    snap.spawner = native_spawner();
    snap.cursor = guest_map_cursor();
    memcpy(snap.actions, dispositions, sizeof dispositions);
    snap.identity = cred;
    encaps_inherit(&snap.encaps, &fl_encaps, pid == 1, snap.spawner == 1);
    snap.mask = blocked;
    snap.barrier = barrier_registered;
    snap.block_page = block_page;
    snap.affinity = fl_guest_affinity_current();
    fl_altstack_save(&snap.alternate);
    snap.fp = *fp;
    snap.regs = *state;
    snap.init = init;
    snap.ld = ld;
    snap.pid = next_pid;
    snap.pgid = pgid;
    snap.session_id = session_id;
    snap.count = 0;
    snap.heap_bytes = guest_heap_bytes();
    memcpy(snap.limits, limits, sizeof limits);
    snap.regs.x[0] = 0;
    if (child_sp)
        snap.regs.sp = child_sp;
    if (clone_flags & FL_CLONE_SETTLS)
        snap.regs.tpidr_el0 = state->x[3];
    snap.set_tid = clone_flags & FL_CLONE_CHILD_SETTID ? state->x[4] : 0;
    snap.clear_tid = clone_flags & FL_CLONE_CHILD_CLEARTID ? (uintptr_t)state->x[4] : 0;
    zx_handle_t regions[] = {init.region, ld.region, guest_arena(), stack_region, guest_low_arena()};
    const size_t header = sizeof snap;
    zx_handle_t batch[64];
    unsigned count = 0, shared = 0;
    size_t sealed_bytes = 0, disk_bytes = 0, private_bytes = 0, copy_bytes[5] = {0};
    struct snapshot_storage storage __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t total;
    zx_info_handle_basic_t stack_info = {0};
    if (stack_vmo)
        TRY(zx_object_get_info(stack_vmo, ZX_INFO_HANDLE_BASIC, &stack_info, sizeof stack_info,
                               NULL, NULL));
    int detail = !strcmp(exe_path, "/system/bin/appspawn");
    zx_time_t t0 = zx_clock_get_monotonic();
    static size_t last_map_count;
    size_t hint = last_map_count ? last_map_count + 64 : detail ? 5120 : 512;
    int maps_rc = snapshot_vmars(&storage, &total, regions, sizeof regions / sizeof *regions, hint);
    if (maps_rc) {
        // Older kernels and restricted VMAR handles may not support this
        // topic. Never feed a partial multi-VMAR result to the child.
        maps_rc = snapshot_maps(&storage, &total);
    } else {
        snap_part.scoped = 1;
        last_map_count = total;
    }
    snap_part.maps = zx_clock_get_monotonic() - t0;
    if (maps_rc || total > UINT32_MAX)
        return 1;
    if (detail)
        guest_ffrt_fork_probe(next_pid, &storage, total);
    storage.segments = calloc(total, sizeof *storage.segments);
    if (!storage.segments)
        return 1;
    struct fork_parameters parameters;
    snapshot_parameter_index(&parameters);
    t0 = zx_clock_get_monotonic();
    snapshot_private_index_begin();
    snap_part.idx = zx_clock_get_monotonic() - t0;
    // Disjoint guest VMARs select a subset of the process map records.
    size_t data = UP(header + total * sizeof *storage.segments);
    size_t payload = data, reused = 0;
    size_t seeded = detail ? fork_template_open(snapshot_handle, payload) : 0;
    zx_handle_t v = *snapshot_handle;
    size_t capacity = seeded ? seeded : data;
    TRY(zx_vmo_set_size(v, capacity));
    // Only the spawner touches these supervisor pages.
    static struct fork_compare scratch;
    zx_handle_t frozen_stack = ZX_HANDLE_INVALID;
    const char *stage;
    int failure;
#define SNAP_FAIL(phase, status) do { stage = (phase); failure = (status); goto fail_batch; } while (0)
#define SNAP_TRY(expr) do { int snap_rc_ = (expr); if (snap_rc_) SNAP_FAIL("io", snap_rc_); } while (0)
    zx_time_t loop_t0 = zx_clock_get_monotonic();
    for (int i = 0; i < 5; i++) {
        zx_info_vmar_t *r = &snap.areas[i];
        if (i == 4 && !regions[i]) {
            *r = (zx_info_vmar_t){0};
            continue;
        }
        int vrc = zx_object_get_info(regions[i], ZX_INFO_VMAR, r, sizeof *r, NULL, NULL);
        if (vrc)
            SNAP_FAIL("vmar-info", vrc);
        for (size_t j = 0; j < total; j++) {
            zx_info_maps_t *m = &storage.maps[j];
            if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || m->base < r->base ||
                m->base - r->base >= r->len || m->size > r->len - (m->base - r->base))
                continue;
            if (snap.count >= total)
                SNAP_FAIL("map-count", -75);
            unsigned perms = m->u.mapping.mmu_flags & 7;
            int sealed = i == 2 ? guest_ro_sealed(m->base, m->size) : 0;
            if (sealed < 0 || (sealed && perms != ZX_VM_PERM_READ))
                SNAP_FAIL("sealed", sealed < 0 ? sealed : -13);
            size_t disk;
            if (!sealed && i != 3 && (perms & ZX_VM_PERM_READ) && !(perms & ZX_VM_PERM_WRITE) &&
                volume_snapshot(m->u.mapping.vmo_koid, m->u.mapping.vmo_offset, m->size, &disk)) {
                storage.segments[snap.count++] = (struct segment){
                    i, perms, SNAP_DISK, m->base - r->base, m->size, disk};
                disk_bytes += m->size;
                continue;
            }
            unsigned kind = sealed ? SNAP_SEALED : SNAP_COPY;
            zx_time_t vt0 = detail ? zx_clock_get_monotonic() : 0;
            // Take a COW snapshot, not an 8 MiB copy, for the guest stack.
            // A nested fork identifies stack fragments by the koid of the
            // first mapping. Preserve that identity across protection splits
            // and channel batches, using one snapshot per fork.
            if (i == 3 && stack_vmo && m->u.mapping.vmo_koid == stack_info.koid &&
                m->u.mapping.vmo_offset == m->base - r->base) {
                int status = ZX_OK;
                if (!frozen_stack)
                    status = zx_vmo_create_child(stack_vmo, ZX_VMO_CHILD_SNAPSHOT, 0,
                                                 STACK_SIZE, &frozen_stack);
                if (!status)
                    status = zx_handle_duplicate(frozen_stack, ZX_RIGHT_SAME_RIGHTS, &batch[count]);
                if (status)
                    SNAP_FAIL("stack", status);
                kind = SNAP_STACK;
                private_bytes += m->size;
            }
            if (sealed && !m->u.mapping.vmo_offset &&
                guest_ro_snapshot(m->base, m->size, m->u.mapping.vmo_koid, &batch[count])) {
                kind = SNAP_RO_HANDLE;
                sealed_bytes += m->size;
            }
            if (!sealed && (i == 2 || i == 4)) {
                int rc = snapshot_parameter_indexed(&parameters, m->u.mapping.vmo_koid,
                                                    m->base, &batch[count]);
                if (rc < 0)
                    SNAP_FAIL("parameter", rc);
                if (rc)
                    kind = SNAP_PARAMETER;
                else if (i == 4) {
                    rc = snapshot_private_mapping(m->u.mapping.vmo_koid, m->base, m->u.mapping.vmo_offset,
                                              m->size, &batch[count]);
                    if (rc < 0)
                        SNAP_FAIL("low", rc);
                    if (rc)
                        kind = SNAP_LOW;
                } else {
                    rc = snapshot_private_mapping(m->u.mapping.vmo_koid, m->base,
                                                  m->u.mapping.vmo_offset, m->size, &batch[count]);
                    if (!rc) {
                        rc = snapshot_file_copy(m->u.mapping.vmo_koid, m->base,
                                                m->u.mapping.vmo_offset, m->size, &batch[count]);
                        if (rc > 0)
                            kind = SNAP_FILE;
                    } else if (rc > 0)
                        kind = SNAP_PRIVATE;
                    if (rc < 0)
                        SNAP_FAIL("private", rc);
                    if (rc)
                        private_bytes += m->size;
                }
            }
            if (detail)
                snap_part.vmo += zx_clock_get_monotonic() - vt0;
            storage.segments[snap.count++] = (struct segment){
                i, perms, kind, m->base - r->base, m->size,
                kind == SNAP_PARAMETER ? m->u.mapping.vmo_offset : data};
            if (kind != SNAP_COPY && kind != SNAP_SEALED) {
                if (kind == SNAP_PARAMETER)
                    shared++;
                if (++count == 64) {
                zx_time_t ft0 = zx_clock_get_monotonic();
                SNAP_TRY(fork_send_batch(channel, batch, &count));
                snap_part.fd += zx_clock_get_monotonic() - ft0;
                }
                continue;
            }
            // Preserve inaccessible reservations as sparse VMOs, without
            // charging their virtual span against the readable snapshot.
            if (!perms)
                continue;
            if (m->size > SIZE_MAX - data)
                SNAP_FAIL("size", -75);
            if (data + m->size > capacity) {
                capacity = data + m->size;
                if (capacity <= SIZE_MAX - (1UL << 20))
                    capacity += 1UL << 20;
                zx_time_t ct0 = detail ? zx_clock_get_monotonic() : 0;
                int status = zx_vmo_set_size(v, capacity);
                if (detail)
                    snap_part.copy += zx_clock_get_monotonic() - ct0;
                if (status)
                    SNAP_FAIL("resize", status);
            }
            if (perms & ZX_VM_PERM_READ) {
                zx_time_t ct0 = detail ? zx_clock_get_monotonic() : 0;
                int status = fork_template_copy(v, (const void *)m->base, data, m->size,
                                                seeded, &scratch, &reused);
                if (detail)
                    snap_part.copy += zx_clock_get_monotonic() - ct0;
                if (status)
                    SNAP_FAIL("copy", status);
                copy_bytes[i] += m->size;
            } else if (data < seeded) {
                // Non-readable COPY ranges originally occupy zero pages.
                size_t clear = m->size < seeded - data ? m->size : seeded - data;
                int rc = zx_vmo_op_range(v, ZX_VMO_OP_ZERO, data, clear, NULL, 0);
                if (rc)
                    SNAP_FAIL("zero", rc);
            }
            data += m->size;
        }
    }
    if (detail) {
        if (data < seeded) {
            int rc = zx_vmo_set_size(v, data);
            if (rc)
                SNAP_FAIL("trim", rc);
        }
        fork_template_seed(v, payload, data);
        LOG("FL_FORK_TEMPLATE child=%d payload=%zu seed=%zu reused=%zu mapped=%u\n",
            next_pid, data - payload, seeded, reused, (unsigned)(seeded && spawn_template.view));
    }
    if (frozen_stack) {
        zx_handle_close(frozen_stack);
        frozen_stack = ZX_HANDLE_INVALID;
    }
    snap_part.loop = zx_clock_get_monotonic() - loop_t0;
    snapshot_private_index_end();
    t0 = zx_clock_get_monotonic();
    int status = guest_vma_save(v, &data, &snap.vma_bytes);
    if (status)
        SNAP_FAIL("vma", status);
    status = filter_save(v, &data, &snap.filter);
    if (status)
        SNAP_FAIL("filter", status);
    snap.dir_offset = data;
    status = snapshot_reserve_directories(v, data);
    if (!status)
        status = snapshot_directories(v, data, &snap.dirs);
    if (status)
        SNAP_FAIL("directories", status);
    snap_part.dir = zx_clock_get_monotonic() - t0;
    zx_time_t fd_t0 = zx_clock_get_monotonic();
    SNAP_TRY(fork_send_batch(channel, batch, &count));
    SNAP_TRY(snapshot_socketpairs(channel, &snap.pair_fds));
    SNAP_TRY(pty_fork_snapshot(channel, &snap.pty_fds));
    SNAP_TRY(debug_pseudo_fork_send(channel));
    SNAP_TRY(sb_snapshot_extra_fds(channel, &snap.extra_fds));
    SNAP_TRY(fb34_snapshot(channel, &snap.anon_fds));
    snap_part.fd += zx_clock_get_monotonic() - fd_t0;
    if (detail)
        LOG("FL_FORK_RO child=%d shared_bytes=%zu\n", next_pid, sealed_bytes);
    LOG("FL_SNAPSHOT pid=%d size=%zu maps=%u shared=%u disk_bytes=%zu cow_bytes=%zu "
        "copy=%zu a0=%zu a1=%zu a2=%zu a4=%zu\n",
        next_pid, data, snap.count, shared, disk_bytes, private_bytes,
        copy_bytes[0] + copy_bytes[1] + copy_bytes[2] + copy_bytes[3] + copy_bytes[4],
        copy_bytes[0], copy_bytes[1], copy_bytes[2], copy_bytes[4]);
    t0 = zx_clock_get_monotonic();
    SNAP_TRY(zx_vmo_write(v, &snap, 0, header));
    SNAP_TRY(zx_vmo_write(v, storage.segments, header, snap.count * sizeof *storage.segments));
    snap_part.dir += zx_clock_get_monotonic() - t0;
    return 0;
fail_batch:
    if (frozen_stack)
        zx_handle_close(frozen_stack);
    snapshot_private_index_end();
    zx_handle_close_many(batch, count);
    LOG("FL_SNAPSHOT_FAIL parent=%d bytes=%zu maps=%u stage=%s rc=%d\n",
        pid, data, snap.count, stage, failure);
    return 1;
}
#undef SNAP_FAIL
#undef SNAP_TRY
static void proc_seed_map_count(size_t count);
// The first child syscall otherwise parses the full policy synchronously
// under the guest gate. Overlap it with mapping restoration. The worker
// takes no snapshot pointers and the read-only ROM lives for the process.
static int spawn_prepare_policy(void *arg) {
    zx_time_t start = zx_clock_get_monotonic();
    int rc = security_prepare_appspawn();
    zx_time_t end = zx_clock_get_monotonic();
    LOG("FL_SPAWN_POLICY pid=%u start_ms=%ld end_ms=%ld elapsed_us=%ld rc=%d\n",
        (unsigned)(uintptr_t)arg, (long)(start / 1000000), (long)(end / 1000000),
        (long)((end - start) / 1000), rc);
    return rc;
}
static int restore_guest_inner(zx_handle_t v, struct image *init, struct image *ld,
                               zx_restricted_state_t *state, struct simd *fp) {
    static struct snapshot snap;
    const size_t header = sizeof snap;
    zx_time_t entry = zx_clock_get_monotonic();
    TRY(zx_vmo_read(v, &snap, 0, header));
    if (!memchr(snap.executable, 0, sizeof snap.executable) || snap.executable[0] != '/' ||
        snap.dir_offset < header || snap.filter.bytes > snap.dir_offset - header ||
        snap.vma_bytes > snap.dir_offset - header - snap.filter.bytes ||
        snap.count > (snap.dir_offset - header - snap.filter.bytes - snap.vma_bytes) / sizeof(struct segment))
        return 1;
    zx_handle_t regions[5] = {0};
    for (int i = 0; i < 4; i++) {
        regions[i] = zx_take_startup_handle(PA_HND(PA_USER2, i + 1));
        if (!regions[i])
            return 1;
    }
    if (snap.areas[4].len) {
        regions[4] = zx_take_startup_handle(PA_HND(PA_USER2, 7));
        if (!regions[4])
            return 1;
    }
    TRY(set_arena(regions[2], snap.areas[2].base, snap.areas[2].len, snap.heap_bytes, snap.cursor));
    restore_map_state(regions[4], snap.areas[4].base, snap.areas[4].len, snap.cursor);
    TRY(guest_vma_restore(v, snap.dir_offset - snap.filter.bytes, snap.vma_bytes));
    zx_handle_t channel = zx_take_startup_handle(PA_HND(PA_USER2, 6)), batch[64];
    unsigned used = 0, count = 0;
    int trace_spawn = !strcmp(snap.executable, "/system/bin/appspawn");
    if (trace_spawn) {
        thrd_t worker;
        if (thrd_create(&worker, spawn_prepare_policy, (void *)(uintptr_t)snap.pid) == thrd_success) {
            if (thrd_detach(worker) != thrd_success)
                thrd_join(worker, NULL);
        } else {
            // Normal first-use preparation in bind_guest_dac is mandatory.
            LOG("FL_SPAWN_POLICY pid=%u fallback=sync\n", (unsigned)snap.pid);
        }
    }
    struct fork_disk disk __attribute__((cleanup(fork_disk_close))) = {0};
    struct fork_map_pool pool __attribute__((cleanup(fork_map_pool_close))) = {0};
    struct liblinux_tcb_time before = {0}, after = {0};
    int scheduled = trace_spawn && !liblinux_pal_get_task_sched_time(&before);
    int64_t read_ns = 0, disk_ns = 0;
    unsigned disk_maps = 0, map_calls = 0, shared_segs = 0;
    unsigned image_ranges = 0, image_skipped = 0;
    zx_time_t image_ns = 0;
    zx_time_t map_start = trace_spawn ? zx_clock_get_monotonic() : 0;
    struct fork_map_time timing = {.start = map_start, .batch_start = map_start};
    uintptr_t inherited_floor = UINTPTR_MAX;
    pool.all = malloc((size_t)snap.count * sizeof *pool.all);
    pool.refs = malloc((size_t)snap.count * sizeof *pool.refs);
    pool.shared = calloc(snap.count, 1);
    if (!pool.all || !pool.refs || !pool.shared)
        return 1;
    zx_time_t reading = trace_spawn ? zx_clock_get_monotonic() : 0;
    TRY(zx_vmo_read(v, pool.all, header, (size_t)snap.count * sizeof *pool.all));
    if (trace_spawn)
        read_ns += zx_clock_get_monotonic() - reading;
    // All COPY payloads live in non-overlapping page-aligned ranges of v. One
    // snapshot child VMO of v maps those ranges at m.data - cow_base with the
    // same per-page parent COW semantics as per-segment children at m.data.
    size_t cow_base = 0, cow_end = 0;
    for (unsigned i = 0; i < snap.count; ++i) {
        const struct segment *m = &pool.all[i];
        if (m->shared != SNAP_COPY || !m->perms || m->size > SIZE_MAX - m->data ||
            m->data + m->size > SIZE_MAX - 4095)
            continue;
        size_t lo = m->data & ~4095UL, hi = (m->data + m->size + 4095) & ~4095UL;
        if (!cow_end || lo < cow_base)
            cow_base = lo;
        if (hi > cow_end)
            cow_end = hi;
    }
    if (cow_end > cow_base) {
        zx_handle_t child = 0;
        if (!zx_vmo_create_child(v, ZX_VMO_CHILD_SNAPSHOT, cow_base, cow_end - cow_base, &child) &&
            child) {
            pool.cow = child;
            int need_exec = 0;
            for (unsigned i = 0; i < snap.count; ++i)
                if (pool.all[i].shared == SNAP_COPY && (pool.all[i].perms & ZX_VM_PERM_EXECUTE)) {
                    need_exec = 1;
                    break;
                }
            if (need_exec) {
                zx_handle_t dup = 0, exec = 0;
                if (!zx_handle_duplicate(pool.cow, ZX_RIGHT_SAME_RIGHTS, &dup) &&
                    !zx_vmo_replace_as_executable(dup, ZX_HANDLE_INVALID, &exec) && exec)
                    pool.cow_exec = exec;
            }
        }
    }
    // Physical map runs only combine pre-resolved shared handles (disk slices
    // and the shared COW child); channel-received handles stay per segment.
    for (unsigned i = 0; i < snap.count; ++i) {
        const struct segment *m = &pool.all[i];
        if (m->area >= 5 || !regions[m->area] || m->shared > SNAP_RO_HANDLE ||
            (m->shared == SNAP_FILE && m->area != 2) || !m->size ||
            m->offset >= snap.areas[m->area].len || m->size > snap.areas[m->area].len - m->offset)
            return 1;
        if (m->shared == SNAP_DISK) {
            zx_time_t selecting = trace_spawn ? zx_clock_get_monotonic() : 0;
            zx_handle_t part = fork_disk_part(&disk, *m);
            if (trace_spawn) {
                disk_ns += zx_clock_get_monotonic() - selecting;
                ++disk_maps;
            }
            if (!part)
                return 1;
            pool.refs[i] = (struct fork_map_ref){(uintptr_t)regions[m->area],
                ZX_VM_SPECIFIC | m->perms, part, m->offset, m->data, m->size};
            pool.shared[i] = 1;
            ++shared_segs;
        } else if (m->shared == SNAP_COPY && m->perms != 0) {
            zx_handle_t part = (m->perms & ZX_VM_PERM_EXECUTE) ? pool.cow_exec : pool.cow;
            if (part && m->data >= cow_base && m->data - cow_base < cow_end - cow_base &&
                m->size <= cow_end - cow_base - (m->data - cow_base)) {
                pool.refs[i] = (struct fork_map_ref){(uintptr_t)regions[m->area],
                    ZX_VM_SPECIFIC | m->perms, part, m->offset, m->data - cow_base, m->size};
                pool.shared[i] = 1;
                ++shared_segs;
            }
        }
    }
    for (unsigned i = 0; i < snap.count;) {
        unsigned run_n = fork_map_run_len(pool.refs, pool.shared, snap.count, i);
        struct segment m = pool.all[i];
        zx_handle_t part;
        unsigned flags;
        size_t vmo_off, map_off, map_size;
        uintptr_t address;
        int borrowed = pool.shared[i] != 0;
        if (borrowed) {
            part = pool.refs[i].part;
            flags = pool.refs[i].flags;
            vmo_off = pool.refs[i].vmo_off;
            map_off = pool.refs[i].offset;
            map_size = 0;
            for (unsigned k = 0; k < run_n; ++k)
                map_size += pool.all[i + k].size;
        } else {
            run_n = 1;
            if (m.shared == SNAP_PARAMETER || m.shared == SNAP_LOW || m.shared == SNAP_PRIVATE ||
                m.shared == SNAP_STACK || m.shared == SNAP_FILE || m.shared == SNAP_RO_HANDLE) {
                if (used == count) {
                    TRY(zx_channel_read(channel, 0, NULL, batch, 0, 64, NULL, &count));
                    used = 0;
                    if (!count)
                        return 1;
                }
                part = batch[used++];
            } else if (!m.perms) {
                TRY(zx_vmo_create(m.size, 0, &part));
            } else {
                TRY(zx_vmo_create_child(v, ZX_VMO_CHILD_SNAPSHOT, m.data, m.size, &part));
            }
            if (m.shared == SNAP_STACK && (m.area != 3 || (m.perms & ZX_VM_PERM_EXECUTE))) {
                zx_handle_close(part);
                return 1;
            }
            if (m.shared == SNAP_SEALED || m.shared == SNAP_RO_HANDLE) {
                if (m.area != 2 || m.perms != ZX_VM_PERM_READ) {
                    zx_handle_close(part);
                    return 1;
                }
                TRY(zx_handle_replace(part, ZX_RIGHT_MAP | ZX_RIGHT_READ, &part));
                int restored = guest_ro_restore(snap.areas[2].base + m.offset, m.size);
                if (restored)
                    zx_handle_close(part);
                TRY(restored);
            }
            if (m.shared != SNAP_DISK && (m.perms & ZX_VM_PERM_EXECUTE))
                TRY(zx_vmo_replace_as_executable(part, ZX_HANDLE_INVALID, &part));
            unsigned opts = (m.shared == SNAP_PARAMETER || m.shared == SNAP_FILE ||
                             m.shared == SNAP_RO_HANDLE) ? ZX_VM_ALLOW_FAULTS : 0;
            flags = ZX_VM_SPECIFIC | opts | m.perms;
            vmo_off = fork_map_offset(m);
            map_off = m.offset;
            map_size = m.size;
        }
        zx_time_t prepared = trace_spawn ? zx_clock_get_monotonic() : 0;
        int mrc = zx_vmar_map(regions[m.area], flags, map_off, part, vmo_off, map_size, &address);
        zx_time_t mapped = trace_spawn ? zx_clock_get_monotonic() : 0;
        ++map_calls;
        if (mrc) {
            if (!borrowed)
                zx_handle_close(part);
            LOG("FL_ERROR line=%d status=%d\n", __LINE__, mrc);
            return 1;
        }
        // Batch PTE creation on AppSpawn's return from fork. MAP_RANGE
        // skips uncommitted pages, unlike PREFETCH or COMMIT. Failure
        // leaves the valid, demand-paged mapping in place.
        if (trace_spawn && fork_image_pages(m, map_size)) {
            if (zx_vmar_op_range(regions[m.area], ZX_VMAR_OP_MAP_RANGE, address,
                                 map_size, NULL, 0))
                ++image_skipped;
            else
                ++image_ranges;
            image_ns += zx_clock_get_monotonic() - mapped;
        }
        if (borrowed) {
            for (unsigned k = 0; k < run_n; ++k) {
                const struct segment *mk = &pool.all[i + k];
                uintptr_t a = address + (mk->offset - m.offset);
                if (mk->area == 3 && a < inherited_floor)
                    inherited_floor = a;
            }
            if (trace_spawn) {
                zx_time_t done_at = zx_clock_get_monotonic();
                fork_map_record(&timing, i, snap.count, m, prepared, mapped, done_at);
                for (unsigned k = 1; k < run_n; ++k)
                    fork_map_record(&timing, i + k, snap.count, pool.all[i + k],
                                    done_at, done_at, done_at);
            }
        } else {
            if (m.area == 3 && address < inherited_floor)
                inherited_floor = address;
            if (m.shared == SNAP_STACK && !stack_vmo) {
                stack_vmo = part;
            } else if (m.shared == SNAP_PRIVATE || m.shared == SNAP_LOW) {
                if (m.area != (m.shared == SNAP_LOW ? 4u : 2u)) {
                    zx_handle_close(part);
                    return 1;
                }
                TRY(take_private_mapping(part, address, m.size, m.perms));
                if (snap.block_page && address == snap.block_page) {
                    if (m.shared != SNAP_PRIVATE || m.size != 4096 || m.perms != 3)
                        return 1;
                    TRY(block_restore(address));
                }
            } else if (m.shared == SNAP_PARAMETER) {
                TRY(bind_parameter_mapping(address, part));
            } else if (m.shared == SNAP_FILE) {
                take_file_mapping(part, address, m.size);
            } else if (m.shared != SNAP_DISK) {
                zx_handle_close(part);
            }
            if (trace_spawn)
                fork_map_record(&timing, i, snap.count, m, prepared, mapped, zx_clock_get_monotonic());
        }
        i += run_n;
    }
    fork_map_pool_close(&pool);
    if (block_page != snap.block_page)
        return 1;
    zx_time_t map_end = trace_spawn ? zx_clock_get_monotonic() : 0;
    if (scheduled)
        scheduled = !liblinux_pal_get_task_sched_time(&after) && after.runtime >= before.runtime &&
                    after.ready >= before.ready;
    TRY(inherit_socketpairs(channel, snap.pair_fds));
    TRY(pty_fork_inherit(channel, snap.pty_fds));
    TRY(debug_pseudo_fork_receive(channel));
    TRY(sb_inherit_extra_fds(channel, snap.extra_fds));
    TRY(fb34_inherit(channel, snap.anon_fds, snap.pid));
    zx_time_t fd_end = trace_spawn ? zx_clock_get_monotonic() : 0;
    uint32_t received = 0;
    zx_handle_t controls[3];
    TRY(zx_channel_read(channel, 0, NULL, controls, 0, 3, NULL, &received));
    if (received != 3)
        return 1;
    TRY(oom_attach(controls[2]));
    signal_receiver = controls[0];
    TRY(fl_session_start(snap.pid, snap.session_id, snap.pgid, controls[1]));
    zx_handle_close(channel);
    *init = snap.init;
    init->region = regions[0];
    *ld = snap.ld;
    ld->region = regions[1];
    exe_path = snap.executable;
    TRY(restore_fs_context(snap.label, snap.directory));
    TRY(restore_roots(&snap.roots));
    TRY(native_inherit(snap.native, snap.first_caller, snap.spawner));
    stack_region = regions[3];
    stack = (void *)snap.areas[3].base;
    stack_floor = inherited_floor;
    argv_bytes = snap.argv_bytes;
    fork_clear_tid = snap.clear_tid;
    *state = snap.regs;
    *fp = snap.fp;
    cred = snap.identity;
    fl_encaps = snap.encaps;
    memcpy(limits, snap.limits, sizeof limits);
    fl_mlock_limit(&locked, limits[R_MEMLOCK][0]);
    pid = snap.pid;
    fifo_fork_resume();
    pidns_root = fl_pidns_root();
    fork_set_tid = snap.set_tid;
    if (pidns_root || fl_private_netns())
        LOG("FL_NS_CHILD pid=%d inner=%d root=%d net=%u\n", pid, fl_pidns_inner(pid), pidns_root, fl_netns_id());
    TRY(filter_restore(v, snap.dir_offset, &snap.filter));
    pgid = snap.pgid;
    session_id = snap.session_id;
    memcpy(dispositions, snap.actions, sizeof dispositions);
    blocked = snap.mask;
    barrier_registered = snap.barrier;
    fl_guest_affinity_seed(pid, snap.affinity);
    fl_altstack_restore(&snap.alternate);
    TRY(inherit_directories(v, snap.dir_offset, snap.dirs));
    zx_handle_close(v);
    proc_seed_map_count(snap.count);
    if (trace_spawn)
        guest_ffrt_fork_probe(pid, NULL, 0);
    zx_time_t restored = zx_clock_get_monotonic();
    LOG("FL_FORK_CHILD pid=%d mappings=%u heap_bytes=%zu ms=%ld\n", pid, snap.count,
        guest_heap_bytes(), (long)(restored / 1000000));
    if (trace_spawn)
        LOG("FL_SPAWN_RESTORE pid=%d entry_ms=%ld setup_ns=%ld maps_ns=%ld fds_ns=%ld state_ns=%ld\n",
            pid, (long)(entry / 1000000), (long)(map_start - entry), (long)(map_end - map_start),
            (long)(fd_end - map_end), (long)(restored - fd_end));
    if (trace_spawn)
        LOG("FL_SPAWN_DISK pid=%d maps=%u slices=%u desc_ns=%ld disk_ns=%ld maps_cpu_ns=%ld "
            "maps_ready_ns=%ld\n", pid, disk_maps, disk.used,
            (long)read_ns, (long)disk_ns, scheduled ? (long)(after.runtime - before.runtime) : -1L,
            scheduled ? (long)(after.ready - before.ready) : -1L);
    if (trace_spawn && timing.batches)
        LOG("FL_SPAWN_MAPS pid=%d batches=%u slow_batches=%u first=%u count=%u batch_ns=%ld "
            "slow_items=%u index=%u kind=%u area=%u perms=%u bytes=%zu item_ns=%ld "
            "prepare_ns=%ld map_ns=%ld finish_ns=%ld\n",
            pid, timing.batches, timing.slow_batches, timing.first, timing.count, (long)timing.batch_ns,
            timing.slow_items, timing.index, timing.item.shared, timing.item.area, timing.item.perms,
            timing.item.size, (long)timing.item_ns, (long)timing.prepare_ns, (long)timing.map_ns,
            (long)timing.finish_ns);
    if (trace_spawn)
        LOG("FL_SPAWN_RUNS pid=%d segs=%u calls=%u shared=%u image_ranges=%u image_fallback=%u image_us=%ld\n",
            pid, snap.count, map_calls, shared_segs, image_ranges, image_skipped, (long)(image_ns / 1000));
    return 0;
}
static int restore_guest(zx_handle_t v, struct image *init, struct image *ld,
                         zx_restricted_state_t *state, struct simd *fp) {
    int rc = restore_guest_inner(v, init, ld, state, fp);
    if (rc)
        sb_preexec_fail("fork-restore", rc, "restore_guest");
    return rc;
}
static void watch_child(int child);
static void forget_child(int child, unsigned generation);
static long clone_guest(struct image init, struct image ld, zx_restricted_state_t *state,
                        struct simd *fp) {
    // Restoring these as generic RX pages would lose the JIT policy and
    // ownership of the alternate view. Require an explicit child backend.
    if (guest_jit_mapped())
        return -95;
    // Process clone via snapshot also serves musl posix_spawn's
    // CLONE_VM|CLONE_VFORK|SIGCHLD with a child stack. Memory is COW-isolated;
    // posix_spawn synchronizes its parent through its CLOEXEC pipe. Legacy
    // clone masks flags to the low 32 bits.
    uint32_t flags = (uint32_t)state->x[0];
    if (flags & FL_CLONE_NS_MASK) {
        LOG("FL_NS_CLONE pid=%d flags=%x admin=%d\n", pid, flags, guest_mount_capable());
        if (!guest_mount_capable())
            return -EPERM;
    }
    if (!fl_clone_process_flags_valid(flags))
        return -22;
    // AppSpawn supplies a per-process fork ceiling. Unreaped children
    // retain their PID slot. Thread creation uses task_reserve separately.
    if (direct_children >= encaps_fork_limit(&fl_encaps))
        return -EAGAIN;
    zx_handle_t v;
    if (zx_vmo_create(0, ZX_VMO_RESIZABLE, &v))
        return -12;
    zx_handle_t tx, rx;
    if (zx_channel_create(0, &tx, &rx)) {
        zx_handle_close(v);
        return -12;
    }
    zx_time_t spawn_start = exe_path && !strcmp(exe_path, "/system/bin/appspawn")
                                ? zx_clock_get_monotonic() : 0;
    int next_pid = fl_session_reserve_ns(!!(flags & FL_CLONE_NEWPID), !!(flags & FL_CLONE_NEWNET));
    if (next_pid < 0) {
        zx_handle_close(tx);
        zx_handle_close(rx);
        zx_handle_close(v);
        return next_pid;
    }
    int rc = task_reserve(next_pid);
    if (rc) {
        fl_session_reap(next_pid, fl_session_generation(next_pid));
        zx_handle_close(tx);
        zx_handle_close(rx);
        zx_handle_close(v);
        return rc;
    }
    zx_time_t snap_t0 = zx_clock_get_monotonic();
    int hold_error = fork_hold_peers();
    rc = hold_error;
    if (!rc) {
        rc = snapshot_guest(next_pid, &v, tx, init, ld, state, fp, (uintptr_t)state->x[1], flags);
        fork_release_peers();
    }
    zx_time_t snap_t1 = zx_clock_get_monotonic();
    if (rc)
        sb_preexec_fail("fork-snapshot", rc, "clone_guest");
    zx_handle_t parent = 0, controls[3] = {0};
    if (!rc)
        rc = zx_channel_create(0, &parent, &controls[0]);
    if (!rc) {
        rc = fl_session_share(&controls[1]);
        if (!rc)
            rc = oom_fork(next_pid, &controls[2]);
        if (!rc)
            rc = zx_channel_write(tx, 0, NULL, 0, controls, 3);
        else {
            zx_handle_close(controls[0]);
            if (controls[1])
                zx_handle_close(controls[1]);
        }
    }
    zx_handle_close(tx);
    zx_handle_t proc = 0;
    zx_handle_t endpoint = rc ? 0 : pid == 1 ?
        hub_child(next_pid, fl_session_generation(next_pid)) : hub_client();
    if (!rc && !endpoint)
        rc = -12;
    zx_time_t launch_t0 = zx_clock_get_monotonic();
    if (!rc)
        rc = launch_fork(runner_vmo, next_vdso, v, endpoint, rx, &proc);
    else
        zx_handle_close(rx);
    fifo_fork_finish(!rc);
    int64_t launch_ns = zx_clock_get_monotonic() - launch_t0;
    LOG("FL_SNAP_PART pid=%d child=%d ms=%ld maps_ns=%ld idx_ns=%ld loop_ns=%ld vmo_ns=%ld "
        "copy_ns=%ld dir_ns=%ld fd_ns=%ld launch_ns=%ld scoped=%u\n",
        pid, next_pid, (long)((snap_t1 - snap_t0) / 1000000), (long)snap_part.maps,
        (long)snap_part.idx, (long)snap_part.loop, (long)snap_part.vmo, (long)snap_part.copy,
        (long)snap_part.dir, (long)snap_part.fd, (long)launch_ns, snap_part.scoped);
    if (!rc) {
        signal_clients[next_pid] = parent;
        add_child(next_pid, proc);
        watch_child(next_pid);
    } else if (parent) {
        zx_handle_close(parent);
    }
    zx_handle_close(v);
    if (rc) {
        sb_preexec_fail("fork-launch", rc, "launch_fork");
        task_remove(next_pid);
        fl_session_reap(next_pid, fl_session_generation(next_pid));
        return hold_error ? hold_error : -12;
    }
    // kernel_clone publishes parent_tid after copying the mm. Never
    // dirty the child's private copy or publish a failed launch.
    if (flags & FL_CLONE_PARENT_SETTID)
        (void)__arch_copy_to_user((void *)state->x[2], &next_pid, sizeof next_pid);
    if (fl_session_generation(next_pid) >= FL_PID_LIMIT)
        LOG("FL_PID_REUSE parent=%d child=%d generation=%u\n", pid, next_pid,
            fl_session_generation(next_pid));
    if (pid != 1)
        LOG("FL_FORK_NESTED parent=%d child=%d\n", pid, next_pid);
    if (spawn_start)
        LOG("FL_SPAWN_FORK parent=%d child=%d start_ms=%ld launch_ms=%ld\n",
            pid, next_pid, (long)(spawn_start / 1000000), (long)(zx_clock_get_monotonic() / 1000000));
    return next_pid;
}

#include "wait-child.inc"

// Probe the actual kernel process handles, independently of the guest logs.
#include <threads.h>
static int observe(void *unused) {
    (void)unused;
    zx_time_t start = zx_clock_get_monotonic();
    // BOOT_TIMER_COUNT_STEP in hwbootfail/common/bootfail_timer.c is 5s.
    // Keep process snapshots at 6s, independent of the timer cadence.
    for (unsigned seconds = 1; seconds <= 301 * 6; ++seconds) {
        if (seconds % 5 && seconds % 6)
            continue;
        zx_nanosleep(start + seconds * 1000000000LL);
        if (!(seconds % 5))
            fl_bbox_tick();
        if (seconds % 6)
            continue;
        unsigned tick = seconds / 6, emitted = 0;
        zx_time_t sweep = start + seconds * 1000000000LL;
        for (int i = 1; i < FL_PID_LIMIT; i = next_child(i + 1)) {
            if (i != 1 && !children[i])
                continue;
            zx_handle_t h, source = i == 1 ? zx_process_self() : atomic_load(&children[i]);
            int copied = source && !zx_handle_duplicate(source, ZX_RIGHT_SAME_RIGHTS, &h);
            if (!copied)
                continue;
            char name[32] = {0};
            zx_info_process_t info;
            size_t actual = 0, n = 0;
            zx_koid_t ids[64];
            if (zx_object_get_info(h, ZX_INFO_PROCESS, &info, sizeof info, NULL, NULL)) {
                zx_handle_close(h);
                continue;
            }
            zx_object_get_property(h, ZX_PROP_NAME, name, sizeof name);
            zx_object_get_info(h, ZX_INFO_PROCESS_THREADS, ids, sizeof ids, &actual, &n);
            LOG("FL_CHECK t=%u pid=%d name=%s live=%d threads=%zu rc=%ld\n", tick * 6, i, name,
                (info.flags & 3) == 1 && n > 0, n, info.return_code);
            // Address-space statistics run separately in procsum_watch.
            // Never hold up the periodic BBox and liveness checks on a PTE walk.
            // A process handle can stay live even if its loader stops progressing.
            // Sample the initial renderer thread while it is the only one.
            if (actual == 1 && n == 1 && !strcmp(name, "render_service")) {
                zx_handle_t thread;
                zx_info_thread_t state;
                zx_info_thread_stats_t stats;
                zx_status_t status = zx_object_get_child(h, ids[0], ZX_RIGHT_INSPECT, &thread);
                if (!status) {
                    status = zx_object_get_info(thread, ZX_INFO_THREAD, &state, sizeof state,
                                                NULL, NULL);
                    if (!status)
                        status = zx_object_get_info(thread, ZX_INFO_THREAD_STATS, &stats,
                                                    sizeof stats, NULL, NULL);
                    zx_handle_close(thread);
                }
                if (!status)
                    LOG("FL_RENDER t=%u pid=%d tid=%lu state=%x runtime_ns=%ld\n", tick * 6, i,
                        ids[0], state.state, stats.total_runtime);
                else
                    LOG("FL_RENDER t=%u pid=%d status=%d\n", tick * 6, i, status);
            }
            zx_handle_close(h);
            pace_observer(sweep, ++emitted, 4);
        }
    }
    return 0;
}
