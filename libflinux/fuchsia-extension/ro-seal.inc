// SPDX-License-Identifier: GPL-2.0-only
// Huawei hm_security.h HM_PR_SET_RO_SEAL; sysmgr/intapi/mem/ro_seal.h
// RO_SEAL_SET_RANGE. All access is serialized by the guest VM gate.
// The fd, page source and loader mappings are never granted a new right.
struct ro_span { uintptr_t start, end; zx_handle_t source; zx_koid_t koid; };
// musl seals RELRO immediately after mprotect(PROT_READ). Retain that
// proof for one request only. Any intervening VM operation invalidates it
// before attempting changes, even if a multi-step mremap fails partway.
static struct ro_span last_private_read;
static struct ro_span *seals;
static size_t seal_count, seal_space;

static size_t ro_position(uintptr_t start) {
    size_t lo = 0, hi = seal_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (seals[mid].end <= start)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
int guest_ro_sealed(uintptr_t start, size_t size) {
    size_t i = ro_position(start);
    return i < seal_count && size &&
           (start >= seals[i].start || seals[i].start - start < size);
}
// Never reuse a handle for a fragment, a replaced VMO or an inherited
// seal without a retained source. The caller falls back to a fresh copy.
int guest_ro_snapshot(uintptr_t start, size_t size, uint64_t koid, uint32_t *out) {
    size_t i = ro_position(start);
    if (i == seal_count)
        return 0;
    const struct ro_span *s = &seals[i];
    if (!s->source || s->koid != koid || s->start != start || size != s->end - start)
        return 0;
    return !zx_handle_duplicate(s->source, ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_TRANSFER, out);
}
static int ro_reserve(void) {
    if (seal_count < seal_space)
        return 0;
    // Each interval occupies at least one page of the guest VMAR.
    size_t capacity = seal_space ? seal_space * 2 : 16;
    if (capacity > arena_capacity / 4096)
        return -12;
    struct ro_span *next = realloc(seals, capacity * sizeof *next);
    if (!next)
        return -12;
    seals = next;
    seal_space = capacity;
    return 0;
}
static void ro_record(uintptr_t start, size_t size, zx_handle_t source, zx_koid_t koid) {
    size_t i = ro_position(start);
    memmove(seals + i + 1, seals + i, (seal_count - i) * sizeof *seals);
    seals[i] = (struct ro_span){start, start + size, source, koid};
    ++seal_count;
}
// Called only by fork restore before running a guest instruction. At this
// point the child's VMAR has been allocated but set_arena has not run.
int guest_ro_restore(uintptr_t start, size_t size) {
    if (!size || size > arena_capacity || ((start | size) & 4095) ||
        start > UINTPTR_MAX - size || guest_ro_sealed(start, size))
        return -22;
    if (ro_reserve())
        return -12;
    ro_record(start, size, 0, 0);
    return 0;
}

// Keep private file copies separate from movable, decommittable anonymous
// mappings. Retain their VMOs for fork even when the loader closes the fd.
// Match the live koid and interval before sealing or taking a snapshot.
#include "fork-file.inc"
void fl_map_handle_counts(unsigned *priv, unsigned *ro) {
    *priv = *ro = 0;
    for (const struct movable *m = private_maps; m; m = m->next)
        ++*priv;
    for (const struct ro_source *s = ro_sources; s; s = s->next)
        ++*ro;
}
static void remember_file_copy(zx_handle_t v, uintptr_t start, size_t size,
                               const struct file *file, size_t offset, unsigned direct) {
    struct ro_source *s = ro_take(v, start, size);
    if (s && guest_rom_file(file) && offset < file->size) {
        s->rom = file->data + offset;
        s->available = file->size - offset;
        s->direct_rom = direct;
    }
}
static void ro_seal_reset(void) {
    last_private_read = (struct ro_span){0};
    for (size_t i = 0; i < seal_count; ++i)
        if (seals[i].source)
            zx_handle_close(seals[i].source);
    free(seals);
    seals = NULL;
    seal_count = seal_space = 0;
    ro_seal_unmap(0, UINTPTR_MAX);
}

static zx_handle_t ro_private_source(zx_koid_t koid, uintptr_t start, size_t off, size_t size) {
    const struct ro_source *s = ro_lookup(koid, start, off, size);
    if (s)
        return s->vmo;
    for (const struct movable *m = private_maps; m; m = m->next) {
        if (start < m->start || start >= m->end || size > m->end - start ||
            off != m->offset + (start - m->start))
            continue;
        zx_info_handle_basic_t info;
        if (!zx_object_get_info(m->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) &&
            info.koid == koid)
            return m->vmo;
    }
    return 0;
}
static int ro_check_source(uintptr_t start, uintptr_t end, zx_handle_t *child) {
    uintptr_t first = start;
    struct snapshot_storage storage __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count;
    if (snapshot_region(&storage, &count, arena))
        return -12;
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &storage.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || start - m->base >= m->size)
            continue;
        if ((m->u.mapping.mmu_flags & 7) != ZX_VM_PERM_READ)
            return -13;
        uintptr_t next = end < m->base + m->size ? end : m->base + m->size;
        size_t off = m->u.mapping.vmo_offset + (start - m->base);
        zx_handle_t parent = ro_private_source(m->u.mapping.vmo_koid, start, off, next - start);
        if (!parent)
            return -95;
        if (next == end) {
            // A seal needs a point-in-time snapshot. For a pager ancestor,
            // unsupported snapshot, or multiple mappings use the copy path.
            if (start == first &&
                zx_vmo_create_child(parent, ZX_VMO_CHILD_SNAPSHOT, off, end - start, child))
                *child = 0;
            return 0;
        }
        start = next;
    }
    return -12;
}
int guest_ro_seal(uintptr_t start, size_t size) {
    if (block_page && size && start < block_page + 4096 &&
        (start >= block_page || size > block_page - start))
        return -1;
    if (!size || ((start | size) & 4095) || size > UINTPTR_MAX - start)
        return -22;
    if (!arena || !inside(start, size))
        return -95;
    if (guest_ro_sealed(start, size)) {
        const struct ro_span *s = &seals[ro_position(start)];
        return start >= s->start && start + size <= s->end ? 0 : -1;
    }
    int proven = start >= last_private_read.start && start + size <= last_private_read.end;
    last_private_read = (struct ro_span){0};
    if (ro_reserve())
        return -12;
    zx_handle_t v = 0, ro;
    int rc = ro_check_source(start, start + size, &v);
    // mprotect proves the range is private even if the cached VMO handle
    // was lost. Only the live mapping check can authorize cloning a handle.
    if (rc && !(proven && (rc == -95 || rc == -12)))
        return rc;
    if (!v) {
        if (zx_vmo_create(size, 0, &v))
            return -12;
        if (zx_vmo_write(v, (const void *)start, 0, size)) {
            zx_handle_close(v);
            return -14;
        }
    }
    // Keep only an immutable supervisor reference for fork. The mapping
    // itself and the restored guest retain the original READ|MAP ceiling.
    zx_handle_t source = 0;
    zx_info_handle_basic_t info = {0};
    if (!zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) &&
        zx_handle_duplicate(v, ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_TRANSFER |
                            ZX_RIGHT_DUPLICATE, &source))
        source = 0;
    if (zx_handle_replace(v, ZX_RIGHT_READ | ZX_RIGHT_MAP, &ro)) {
        if (source)
            zx_handle_close(source);
        return -13;
    }
    uintptr_t mapped;
    rc = zx_vmar_map(arena, ZX_VM_SPECIFIC_OVERWRITE | ZX_VM_PERM_READ,
                     start - base, ro, 0, size, &mapped);
    zx_handle_close(ro);
    if (rc) {
        if (source)
            zx_handle_close(source);
        return -12;
    }
    ro_record(start, size, source, info.koid);
    update_private(start, size, -1);
    ro_seal_unmap(start, size);
    return 0;
}

// A read-only Zircon handle alone would not prevent replacing the whole
// mapping. For the lifetime of this image also reserve the address range.
static long ro_seal_guard(long nr, const uint64_t *x) {
    if (!seal_count)
        return 0;
    uintptr_t start = x[0];
    switch (nr) {
    case FL_brk: {
        uintptr_t bottom = base + arena_capacity / 2;
        uintptr_t old = bottom + heap_bytes;
        if (start >= bottom && start < old) {
            uintptr_t first = (start + 4095) & ~4095UL;
            if (first < old && guest_ro_sealed(first, old - first))
                return old;
        }
        return 0;
    }
    case FL_mprotect:
        return x[2] != ZX_VM_PERM_READ && guest_ro_sealed(start, x[1]) ? -13 : 0;
    case FL_mmap:
        if (!(x[3] & 16))
            return 0;
        break;
    case FL_munmap:
        break;
    case FL_mremap:
        if ((x[3] & 2) && guest_ro_sealed(x[4], x[2]))
            return -1;
        break;
    case FL_madvise:
        if ((unsigned)x[2] != 4 && (unsigned)x[2] != 8 && (unsigned)x[2] != 9 && (unsigned)x[2] != 24)
            return 0;
        start &= 0x00ffffffffffffffUL;
        break;
    default:
        return 0;
    }
    return guest_ro_sealed(start, x[1]) ? -1 : 0;
}
