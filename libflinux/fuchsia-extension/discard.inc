// SPDX-License-Identifier: GPL-2.0-only
// Match the Zircon object, not just its address or guest-reported path.
// A pager slice can be evicted unchanged. Private dirty pages must instead
// return to the original file bytes, including a zero-filled partial page.
// Serialized with the VM operation by the guest gate. A purge may
// intersect several VMA types. Report the union, without guest addresses.
enum { DISCARD_FRESH = 1, DISCARD_COW = 2, DISCARD_HINT = 4, DISCARD_ROM = 8,
       DISCARD_SCAN = 16, DISCARD_ZERO = 32, DISCARD_DIRECT = 64 };
static unsigned discard_paths;

struct discard_record {
    uint64_t vmo_koid, offset, len;
    int op; // 1 = VMAR_DECOMMIT, 2 = VMO_ZERO, 3 = VMAR_DONT_NEED
};
#define DISCARD_RING_SIZE 256
static struct discard_record discard_ring[DISCARD_RING_SIZE];
static unsigned discard_ring_pos;
static void discard_note_koid(uint64_t koid, uint64_t offset, uint64_t len, int op) {
    discard_ring[discard_ring_pos++ & (DISCARD_RING_SIZE - 1)] =
        (struct discard_record){koid, offset, len, op};
}
static void discard_note_vmo(zx_handle_t vmo, uint64_t offset, uint64_t len, int op) {
    zx_info_handle_basic_t info;
    if (!zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        discard_note_koid(info.koid, offset, len, op);
}

// Only a successful offset-zero mapping of a freshly created private
// ROM copy grants this proof. The guest gate serializes VM changes.
// ro_seal_unmap removes overwritten, sealed and unmapped fragments.
// Revoke before a possibly partial move or an executable transition.
// Inherited, pager-backed and ambiguous sources still use the VMAR walk.
static void discard_revoke(uintptr_t start, size_t len) {
    if (!len || start >= ro_high)
        return;
    uintptr_t end = len > UINTPTR_MAX - start ? UINTPTR_MAX : start + len;
    for (struct ro_source *s = ro_sources; s; s = s->next)
        if (s->start < end && start < s->end)
            s->direct_rom = 0;
}

static int restore_rom_bytes(const struct ro_source *s, size_t offset, size_t size) {
    discard_paths |= DISCARD_ROM;
    size_t copy = s->available - offset;
    if (copy > size)
        copy = size;
    if (zx_vmo_write(s->vmo, s->rom + offset, offset, copy) ||
        (copy < size && zx_vmo_op_range(s->vmo, ZX_VMO_OP_ZERO, offset + copy, size - copy, NULL, 0)))
        return -5;
    return 0;
}

static int discard_rom(zx_handle_t region, uintptr_t start, uintptr_t end) {
    // Pager slices and inherited SNAP_FILE copies without a ROM source
    // both take the non-destructive hint path. When no byte restoration
    // is possible, let the VMAR resolve the range directly. A failed hint
    // falls through to the original walk for exact hole/error semantics.
    const struct ro_source *candidate = ro_sources;
    while (candidate && (!candidate->rom || candidate->end <= start || candidate->start >= end))
        candidate = candidate->next;
    if (candidate && candidate->direct_rom && region == arena &&
        ro_covers(candidate, start, end - start)) {
        size_t offset = start - candidate->start;
        zx_info_handle_basic_t info;
        if (offset < candidate->available &&
            !zx_object_get_info(candidate->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) &&
            info.koid == candidate->koid &&
            ro_lookup(info.koid, start, offset, end - start) == candidate) {
            discard_paths |= DISCARD_DIRECT;
            return restore_rom_bytes(candidate, offset, end - start);
        }
    }
    if (!candidate && !zx_vmar_op_range(region, ZX_VMAR_OP_DONT_NEED, start, end - start, NULL, 0)) {
        discard_paths |= DISCARD_HINT;
        return 0;
    }
    discard_paths |= DISCARD_SCAN;
    struct snapshot_storage view __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count;
    if (snapshot_region(&view, &count, region))
        return -12;
    for (size_t i = 0; i < count && start < end; ++i) {
        const zx_info_maps_t *m = &view.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || start - m->base >= m->size)
            continue;
        uintptr_t stop = m->base + m->size;
        if (stop > end)
            stop = end;
        size_t offset = m->u.mapping.vmo_offset + (start - m->base);
        size_t size = stop - start, disk;
        zx_koid_t id = m->u.mapping.vmo_koid;
        if (volume_snapshot(id, offset, size, &disk)) {
            if (!zx_vmar_op_range(region, ZX_VMAR_OP_DONT_NEED, start, size, NULL, 0))
                discard_note_koid(id, offset, size, 3);
        } else {
            const struct ro_source *s = ro_lookup(id, start, offset, size);
            if (!s || !s->rom || offset >= s->available ||
                (m->u.mapping.mmu_flags & ZX_VM_PERM_EXECUTE)) {
                // Private file copies (fork SNAP_FILE) and other mappings
                // without exact ROM bytes must not lose dirty data: issue
                // only a non-destructive hint rather than failing with -95.
                if (!zx_vmar_op_range(region, ZX_VMAR_OP_DONT_NEED, start, size, NULL, 0))
                    discard_note_koid(id, offset, size, 3);
            } else if (restore_rom_bytes(s, offset, size)) {
                return -5;
            }
        }
        start = stop;
    }
    return start == end ? 0 : -12;
}

// Swap a non-executable COW child anonymous subrange to a fresh uncommitted
// VMO. Zeroing a COW snapshot COW-breaks and commits pages that never reach
// Zircon's reclaim lists. Replacing the VMAR range atomically drops the COW
// references and leaves demand-zero pages that DECOMMIT can release later.
// Returns 1 on replacement (caller must not touch *old afterwards), 0 if
// unchanged so the caller can fall back to zeroing.
static int discard_replace_cow(zx_handle_t region, uintptr_t start, uintptr_t stop,
                               const struct movable *old, size_t offset) {
    size_t len = stop - start;
    struct movable *nm = malloc(sizeof *nm);
    if (!nm)
        return 0;
    zx_handle_t nv = 0;
    if (zx_vmo_create(len, 0, &nv)) {
        free(nm);
        return 0;
    }
    zx_handle_t old_vmo = old->vmo;
    unsigned prot = old->prot;
    uintptr_t origin = region == low ? low_start : base;
    uintptr_t at = 0;
    if (zx_vmar_map(region, ZX_VM_SPECIFIC_OVERWRITE | prot, start - origin, nv, 0, len, &at) ||
        at != start) {
        zx_handle_close(nv);
        free(nm);
        return 0;
    }
    *nm = (struct movable){nv, start, stop, 0, prot, NULL, 1};
    discard_note_vmo(old_vmo, offset, len, 1);
    update_private(start, len, -1);
    nm->next = private_maps;
    private_maps = nm;
    return 1;
}

// Allocators often discard several spans in the same arena. Under the VM
// gate, move a hit to the head only if it crosses no overlapping mappings.
// Keep the first-match order even for overlapping records. On a miss the
// same walk supplies the next retained address, clipped to the VMA.
static struct movable *discard_lookup(uintptr_t start, uintptr_t *next) {
    uintptr_t before = 0, after = UINTPTR_MAX;
    for (struct movable **slot = &private_maps; *slot; slot = &(*slot)->next) {
        struct movable *m = *slot;
        if (m->start > start) {
            if (m->start < after)
                after = m->start;
        } else if (m->end <= start) {
            if (m->end > before)
                before = m->end;
        } else {
            if (slot != &private_maps && before <= m->start && m->end <= after) {
                *slot = m->next;
                m->next = private_maps;
                private_maps = m;
            }
            return m;
        }
    }
    if (after < *next)
        *next = after;
    return NULL;
}

// Huawei 6.6 mm/madvise.c madvise_dontneed_free and madvise_walk_vmas.
// FREE is only a lazy, non-destructive eviction hint. DONTNEED and
// DONTNEED_LOCKED (4 and 24) discard private anonymous pages. Fresh
// anonymous ranges decommit in place; non-executable COW child ranges swap
// to a fresh VMO. A hole does not suppress work on later mapped fragments.
static long discard_pages(uintptr_t start, size_t size, unsigned advice) {
    int main_area = inside(start, size);
    if (!main_area && !(low && low_range(start, size)))
        return -12;
    zx_handle_t region = main_area ? arena : low;
    uintptr_t end = start + size;
    long result = 0;
    for (size_t i = vma_find(start); start < end; ++i) {
        if (i >= vma_count || vmas[i].start >= end) {
            result = -12;
            break;
        }
        if (start < vmas[i].start) {
            result = -12;
            start = vmas[i].start;
        }
        uintptr_t limit = end < vmas[i].end ? end : vmas[i].end;
        if (vmas[i].flags & (VMA_FILE | VMA_SHARED)) {
            if (advice == 8)
                return -22;
            if (vmas[i].flags & VMA_FILE) {
                int rc = discard_rom(region, start, limit);
                if (rc)
                    result = rc;
                start = limit;
                continue;
            }
            discard_paths |= DISCARD_HINT;
            // A shared anonymous object must retain its data for other
            // mappings. Give Zircon a non-destructive eviction hint only.
            if (zx_vmar_op_range(region, ZX_VMAR_OP_DONT_NEED,
                                 start, limit - start, NULL, 0))
                result = -95;
            start = limit;
            continue;
        }
        while (start < limit) {
            uintptr_t next = limit;
            struct movable *m = discard_lookup(start, &next);
            if (!m) {
                discard_paths |= DISCARD_HINT;
                // No retained VMO handle: issue a non-destructive hint.
                // ZX_VMAR_OP_ZERO would allocate pages on untouched spans.
                unsigned op = ZX_VMAR_OP_DONT_NEED;
                if (zx_vmar_op_range(region, op, start, next - start, NULL, 0))
                    result = -95;
                start = next;
                continue;
            }
            uintptr_t stop = m->end < limit ? m->end : limit;
            size_t offset = m->offset + (start - m->start);
            if (advice == 8) {
                discard_paths |= DISCARD_HINT;
                // Zeroing or decommitting a still-dirty page before kernel
                // reclaim would lose data. Give only the non-destructive hint.
                if (!zx_vmar_op_range(region, ZX_VMAR_OP_DONT_NEED, start, stop - start, NULL, 0))
                    discard_note_vmo(m->vmo, offset, stop - start, 3);
                else
                    result = -95;
            } else if (!m->fresh_anon && !(m->prot & ZX_VM_PERM_EXECUTE) &&
                       discard_replace_cow(region, start, stop, m, offset)) {
                discard_paths |= DISCARD_FRESH;
                start = stop;
                continue;
            } else {
                // Under the guest gate, mmap/brk own these exact VMO handles.
                // Splits and moves preserve offsets, overwrites drop the old
                // node. Executable COW nodes or failed swaps use ZERO (and a
                // verified VMO ZERO fallback) so parent bytes are never exposed.
                discard_paths |= m->fresh_anon ? DISCARD_FRESH : DISCARD_COW;
                int dec_ok = m->fresh_anon &&
                    !zx_vmar_op_range(region, ZX_VMAR_OP_DECOMMIT, start, stop - start, NULL, 0);
                if (dec_ok)
                    discard_note_vmo(m->vmo, offset, stop - start, 1);
                if (!dec_ok)
                    discard_paths |= DISCARD_ZERO;
                int rc = dec_ok ? 0 : zx_vmar_op_range(region, ZX_VMAR_OP_ZERO, start, stop - start, NULL, 0);
                if (rc) {
                    discard_paths |= DISCARD_SCAN;
                    struct snapshot_storage view __attribute__((cleanup(free_snapshot_storage))) = {0};
                    zx_info_handle_basic_t info;
                    size_t count;
                    if (zx_object_get_info(m->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
                        snapshot_region(&view, &count, region))
                        return -12;
                    uintptr_t pos = start;
                    for (size_t j = 0; j < count && pos < stop; ++j) {
                        const zx_info_maps_t *live = &view.maps[j];
                        if (live->type != ZX_INFO_MAPS_TYPE_MAPPING || pos - live->base >= live->size)
                            continue;
                        if (live->u.mapping.vmo_koid != info.koid ||
                            live->u.mapping.vmo_offset + (pos - live->base) != offset + (pos - start))
                            return -14;
                        pos = live->base + live->size;
                    }
                    if (pos < stop || zx_vmo_op_range(m->vmo, ZX_VMO_OP_ZERO, offset, stop - start, NULL, 0))
                        return -95;
                }
                if (!dec_ok)
                    discard_note_vmo(m->vmo, offset, stop - start, 2);
            }
            start = stop;
        }
    }
    return result;
}
