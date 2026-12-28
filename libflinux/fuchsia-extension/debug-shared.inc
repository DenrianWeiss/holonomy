// SPDX-License-Identifier: GPL-2.0-only
// Each supervisor maps these sparse pages at its own ASLR address. Shared
// entries contain only scalar values or offsets, never pointers or handles.
#define DP_TEXT_CAPACITY (8U << 20)
#define DP_TRACE_SLOT 1600u
#include "bbox-state.h"
struct dp_superblock {
    struct bbox_state bbox;
    _Atomic uint64_t owner;
    _Atomic uint64_t prefixes;
    unsigned mount_count, trace_ready;
    uint32_t inode_count, text_used, trace_id, debug_id, events_id, options_id, overwrite_id, freqdump_id;
    uint32_t buffer_kb;
    int tracing_on, tracer;
    unsigned clock_sel;
    _Atomic unsigned cpu_rr;
    uint64_t counter_clock, base_seq, total_written;
    size_t head, count, ring_bytes, snapshot_len, pipe_sub, start;
    struct dp_mount mounts[DP_MAX_MOUNTS];
    struct dp_inode inodes[DP_MAX_INODES];
    char text[DP_TEXT_CAPACITY];
    uint16_t lengths[DP_TRACE_MAX_LINES];
    _Alignas(4096) char ring[DP_TRACE_MAX_BYTES];
    char snapshot[DP_TRACE_MAX_BYTES + 192];
};
#define DP_STATE_BYTES ((sizeof(struct dp_superblock) + 4095UL) & ~4095UL)
static struct dp_superblock *dp_state;
static zx_handle_t dp_notify;
#ifdef __Fuchsia__
static zx_handle_t dp_state_vmo;
static struct dp_superblock *dp_map_state(zx_handle_t h) {
    uintptr_t addr;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, h, 0, DP_STATE_BYTES, &addr))
        return NULL;
    return (struct dp_superblock *)addr;
}
#endif

// Called at boot before tasks start, or lazily by the stand-alone probes.
int debug_pseudo_start(void) {
    if (dp_state)
        return 0;
#ifdef __Fuchsia__
    zx_handle_t vmo;
    if (zx_vmo_create(DP_STATE_BYTES, 0, &vmo))
        return -DP_ENOMEM;
    if (zx_event_create(0, &dp_notify)) {
        zx_handle_close(vmo);
        return -DP_ENOMEM;
    }
    dp_state = dp_map_state(vmo);
    if (!dp_state) {
        zx_handle_close(dp_notify);
        dp_notify = 0;
        zx_handle_close(vmo);
        return -DP_ENOMEM;
    }
    dp_state_vmo = vmo;
#else
    dp_state = aligned_alloc(_Alignof(struct dp_superblock), DP_STATE_BYTES);
    if (!dp_state)
        return -DP_ENOMEM;
    memset(dp_state, 0, offsetof(struct dp_superblock, text));
#endif
    dp_state->base_seq = 1;
    dp_state->tracing_on = 1;
    dp_state->buffer_kb = DP_TRACE_DEFAULT_KB;
    dp_state->clock_sel = 5;
    return 0;
}

#define dp_inode_count (dp_state->inode_count)
#define dp_inodes (dp_state->inodes)
#define dp_mounts (dp_state->mounts)
#define dp_mount_count (dp_state->mount_count)
#define dp_buffer_kb (dp_state->buffer_kb)
#define dp_tracing_on (dp_state->tracing_on)
#define dp_tracer (dp_state->tracer)
#define dp_clock_sel (dp_state->clock_sel)
#define dp_counter_clock (dp_state->counter_clock)
#define dp_cpu_rr (dp_state->cpu_rr)
#define dp_head (dp_state->head)
#define dp_count (dp_state->count)
#define dp_ring_bytes (dp_state->ring_bytes)
#define dp_base_seq (dp_state->base_seq)
#define dp_total_written (dp_state->total_written)
#define dp_snapshot_len (dp_state->snapshot_len)
#define dp_snapshot_text (dp_state->snapshot)

static struct dp_inode *dp_find_ino(uint32_t ino) {
    uint32_t i = ino - 0x10000U;
    return i < dp_inode_count && dp_inodes[i].active ? &dp_inodes[i] : NULL;
}
#define dp_trace_root dp_find_ino(dp_state->trace_id)
#define dp_debug_root dp_find_ino(dp_state->debug_id)
#define dp_events_dir dp_find_ino(dp_state->events_id)
#define dp_options_dir dp_find_ino(dp_state->options_id)
#define dp_opt_overwrite dp_find_ino(dp_state->overwrite_id)
#define dp_debug_freqdump dp_find_ino(dp_state->freqdump_id)

static uint32_t dp_id(const struct dp_inode *in) { return in ? in->ino : 0; }

// Fast path for unrelated opens. Hash only the first component so no
// descendant of a published mount can be rejected. Collisions are harmless.
static uint64_t dp_prefix(const char *path) {
    unsigned hash = 0;
    if (path && *path == '/')
        for (++path; *path && *path != '/'; ++path)
            hash = hash * 33u + (unsigned char)*path;
    return UINT64_C(1) << (hash & 63);
}
static int dp_possible(const char *path) {
    return dp_state && (atomic_load_explicit(&dp_state->prefixes, memory_order_acquire) & dp_prefix(path));
}

// The per-runner gate is not shared between processes. Track a generation
// tagged writer, so an exited owner cannot wedge subsequent mounts. Nested
// readv/writev dispatch takes the lock once per syscall.
static _Thread_local unsigned dp_depth;
static void dp_acquire(void) {
    if (dp_depth++)
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    uint64_t token = pid ? pid : 1;
#ifdef __Fuchsia__
    token |= (uint64_t)fl_session_generation(pid) << 32;
#endif
    uint64_t old = 0;
    while (!atomic_compare_exchange_weak_explicit(&dp_state->owner, &old, token,
                                                  memory_order_acquire, memory_order_relaxed)) {
#ifdef __Fuchsia__
        if (old && old != token && (old >> 32)) {
            int sid, pgid;
            if (fl_session_generation((unsigned)old) != (old >> 32) ||
                fl_session_query((unsigned)old, &sid, &pgid))
                continue;
        }
        zx_nanosleep(zx_clock_get_monotonic() + 50000);
#endif
        old = 0;
    }
}
static void dp_leave(unsigned *unused) {
    (void)unused;
    if (!--dp_depth)
        atomic_store_explicit(&dp_state->owner, 0, memory_order_release);
}
#define DP_GUARD() unsigned dp_scope __attribute__((unused, cleanup(dp_leave))) = 0; dp_acquire()
