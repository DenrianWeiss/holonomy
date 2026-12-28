// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 mm/mremap.c and Starnix MemoryManager::remap. Only retained
// VMO views are movable. Never reconstruct permissions from a file path or
// a guest descriptor (the fd may have been closed or reused long ago).
enum { MR_MAYMOVE = 1, MR_FIXED = 2, MR_DONTUNMAP = 4 };
static zx_handle_t remap_region(uintptr_t addr, size_t bytes, uintptr_t *origin) {
    if (inside(addr, bytes)) {
        *origin = base;
        return arena;
    }
    if (low && low_range(addr, bytes)) {
        *origin = low_start;
        return low;
    }
    return 0;
}
// mprotect can split a mapping without changing its name. Check that the
// shared range still denotes the same VMO bytes with uniform protection.
static int remap_protection(struct vma_label *view, uintptr_t addr, size_t len,
                            size_t offset, unsigned *prot) {
    struct snapshot_storage storage __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count;
    if (snapshot_region(&storage, &count, inside(addr, len) ? arena : low))
        return -12;
    uintptr_t p = addr, end = addr + len;
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &storage.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || p - m->base >= m->size)
            continue;
        unsigned flags = m->u.mapping.mmu_flags & 7;
        if (m->u.mapping.vmo_koid != view->parameter ||
            m->u.mapping.vmo_offset + (p - m->base) != offset + (p - addr) ||
            (p != addr && flags != *prot))
            return -14;
        *prot = flags;
        p = m->base + m->size;
        if (p >= end)
            return 0;
    }
    return -14;
}

struct remap_plan {
    struct vma_region *spans;
    size_t count;
    // List of source segments plus a fresh tail. Before install, start/end
    // are byte offsets relative to the new base.
    struct movable *moved, *tail, *zeros;
};
static int remap_map_error(int status) {
    if (status == ZX_ERR_ACCESS_DENIED)
        return -13;
    if (status == ZX_ERR_INVALID_ARGS)
        return -22;
    // ZX_ERR_OUT_OF_RANGE / ZX_ERR_ALREADY_EXISTS / ZX_ERR_NO_MEMORY all
    // describe an unavailable target range to Linux mremap (-ENOMEM).
    return -12;
}
static void remap_drop(struct remap_plan *p) {
    while (p->moved)
        drop_private(&p->moved);
    while (p->zeros)
        drop_private(&p->zeros);
    if (p->tail)
        drop_private(&p->tail);
    while (p->count) {
        struct vma_region *r = &p->spans[--p->count];
        vma_put(r->label);
        vma_put(r->shared_view);
    }
    free(p->spans);
}
static int remap_spans(struct remap_plan *p, size_t first, uintptr_t addr,
                       size_t original, size_t length) {
    size_t n = 0;
    uintptr_t end = addr + (original && original < length ? original : length);
    if (!original)
        end = addr + 4096;
    for (uintptr_t cursor = addr; cursor < end; ++n) {
        if (first + n >= vma_count || vmas[first + n].start > cursor ||
            vmas[first + n].shared_view != vmas[first].shared_view)
            return -14;
        cursor = vmas[first + n].end;
    }
    if (vma_reserve(vma_count + n + 4) || !(p->spans = calloc(n, sizeof *p->spans)))
        return -12;
    for (; p->count < n; ++p->count) {
        struct vma_region r = vmas[first + p->count];
        if (r.start < addr) {
            r.offset += addr - r.start;
            r.start = addr;
        }
        r.start -= addr;
        r.end = p->count == n - 1 ? length : r.end - addr;
        if (r.label)
            ++r.label->refs;
        if (r.shared_view)
            ++r.shared_view->refs;
        p->spans[p->count] = r;
    }
    return 0;
}
// Map source segments from duplicate handles of their original VMOs so the
// destination shares the live COW pages rather than a stale T0 snapshot.
// Sibling writes made before the source is unmapped therefore survive.
static struct movable *remap_dup_node(const struct movable *m, size_t offset,
                                      uintptr_t rel_start, uintptr_t rel_end) {
    struct movable *next = calloc(1, sizeof *next);
    if (!next)
        return NULL;
    next->prot = m->prot;
    next->fresh_anon = m->fresh_anon;
    next->offset = offset;
    next->start = rel_start;
    next->end = rel_end;
    if (zx_handle_duplicate(m->vmo, ZX_RIGHT_SAME_RIGHTS, &next->vmo)) {
        free(next);
        return NULL;
    }
    return next;
}
static struct movable *remap_zero_node(size_t size, unsigned prot, int executable,
                                       uintptr_t rel_start, uintptr_t rel_end) {
    struct movable *next = calloc(1, sizeof *next);
    if (!next)
        return NULL;
    next->prot = prot;
    next->fresh_anon = 1;
    next->start = rel_start;
    next->end = rel_end;
    zx_handle_t v;
    if (zx_vmo_create(size, 0, &v)) {
        free(next);
        return NULL;
    }
    if (executable && zx_vmo_replace_as_executable(v, ZX_HANDLE_INVALID, &v)) {
        // The SDK marks the input release_handle, including failure.
        free(next);
        return NULL;
    }
    next->vmo = v;
    return next;
}
static void remap_install(struct movable **slot, uintptr_t base_addr) {
    while (*slot) {
        struct movable *m = *slot;
        *slot = m->next;
        m->start += base_addr;
        m->end += base_addr;
        m->next = private_maps;
        private_maps = m;
    }
}
static void remap_discard(zx_handle_t region, uintptr_t dst, size_t len) {
    zx_vmar_unmap(region, dst, len);
    vma_forget(dst, dst + len);
    update_private(dst, len, -1);
    ro_seal_unmap(dst, len);
}

static int remap_overwrite(zx_handle_t region, uintptr_t off, const struct movable *m) {
    uintptr_t at;
    return zx_vmar_map(region, ZX_VM_SPECIFIC_OVERWRITE | m->prot, off + m->start,
                       m->vmo, m->offset, m->end - m->start, &at);
}

static int remap_reset_source(struct remap_plan *plan, zx_handle_t region,
                              uintptr_t src, uintptr_t origin, size_t len) {
    size_t zeros_n = 0;
    for (struct movable *z = plan->zeros; z; z = z->next)
        ++zeros_n;
    if (vma_reserve(vma_count + zeros_n + plan->count + 8))
        return -12;
    for (struct movable *z = plan->zeros; z; z = z->next) {
        int rc = remap_overwrite(region, src - origin, z);
        if (!rc)
            continue;
        for (struct movable *m = plan->moved; m; m = m->next)
            if (remap_overwrite(region, src - origin, m))
                update_private(src + m->start, m->end - m->start, -1);
        return remap_map_error(rc);
    }
    size_t at = vma_forget(src, src + len);
    for (struct movable *z = plan->zeros; z; z = z->next) {
        struct vma_region r = {src + z->start, src + z->end, 0, 0, NULL, 0, NULL};
        vma_insert(at++, r);
    }
    update_private(src, len, -1);
    remap_install(&plan->zeros, src);
    return 0;
}

// Map every planned segment at *dst without overwriting neighbours on a
// non-fixed move. On failure unmap only what this call mapped at dst.
static int remap_map_private_segments(struct remap_plan *plan, int fixed,
                                      zx_handle_t dest, uintptr_t target,
                                      uintptr_t *dst, size_t *mapped_len) {
    zx_handle_t reg = dest;
    uintptr_t orig = target;
    size_t done = 0;
    *mapped_len = 0;
    for (int part = 0; part < 2; ++part) {
        struct movable *head = part == 0 ? plan->moved : plan->tail;
        for (struct movable *n = head; n; n = n->next) {
            size_t seg_len = n->end - n->start;
            uintptr_t at = 0;
            int rc;
            if (fixed) {
                rc = remap_overwrite(dest, *dst - orig, n);
            } else if (!done) {
                rc = map_guest(n->prot, 0, n->vmo, n->offset, seg_len, dst);
                if (!rc) {
                    at = *dst;
                    reg = remap_region(at, seg_len, &orig);
                    if (!reg)
                        reg = arena, orig = base;
                }
            } else {
                at = *dst + n->start;
                rc = zx_vmar_map(reg, ZX_VM_SPECIFIC | n->prot, at - orig,
                                 n->vmo, n->offset, seg_len, &at);
            }
            if (rc) {
                if (done)
                    remap_discard(reg, *dst, done);
                return remap_map_error(rc);
            }
            done = n->end;
            *mapped_len = done;
        }
    }
    return 0;
}

static long move_mapping(const uint64_t *x) {
    uintptr_t src = x[0], dst = x[4], origin = 0, target = 0;
    unsigned flags = x[3];
    int fixed = flags & MR_FIXED, keep = flags & MR_DONTUNMAP;
    if (!x[2] || x[1] > arena_capacity || x[2] > arena_capacity || (x[3] & ~7UL) ||
        ((fixed || keep) && !(flags & MR_MAYMOVE)) || (src & 4095))
        return -22;
    size_t old = (x[1] + 4095) & ~4095UL, length = (x[2] + 4095) & ~4095UL;
    size_t checked = old ? old : 4096;
    if (keep && old != length)
        return -22;
    zx_handle_t region = remap_region(src, checked, &origin);
    if (!region)
        return -14;
    zx_handle_t dest = fixed ? remap_region(dst, length, &target) : arena;
    if (fixed && (!dest || (dst < src + checked && src < dst + length)))
        return -22;
    size_t first = vma_find(src);
    if (first == vma_count || src < vmas[first].start)
        return -14;
    if (!old && !(vmas[first].flags & VMA_SHARED))
        return -22;
    if (!old && !(flags & MR_MAYMOVE))
        return -12;
    if (!fixed && !keep && old >= length) {
        if (old != length) {
            if (zx_vmar_unmap(region, src + length, old - length))
                return -12;
            vma_forget(src + length, src + old);
            update_private(src + length, old - length, -1);
            ro_seal_unmap(src + length, old - length);
        }
        return src;
    }
    struct remap_plan plan __attribute__((cleanup(remap_drop))) = {0};
    struct vma_label *shared = vmas[first].shared_view;
    zx_handle_t view;
    size_t offset;
    unsigned prot = 0;
    int rc;
    if (shared) {
        offset = vmas[first].offset + (src - vmas[first].start);
        if (offset > INT64_MAX - length)
            return -22;
        view = shared->inherited;
        rc = remap_protection(shared, src, checked, offset, &prot);
        if (rc)
            return rc;
        if (!(vmas[first].flags & VMA_FILE)) {
            uint64_t cap;
            if (zx_vmo_get_size(view, &cap) ||
                (cap < offset + length && zx_vmo_set_size(view, offset + length)))
                return -12;
        }
        prot |= ZX_VM_ALLOW_FAULTS;
    } else {
        if (vmas[first].flags & (VMA_SHARED | VMA_FILE))
            return -12;
        // A private range can span adjacent movable nodes after an earlier
        // expansion. Map each segment from its own VMO and offset.
        size_t moved_src = length < old ? length : old;
        uintptr_t cur = src, end_old = src + moved_src;
        struct movable **link = &plan.moved, **zeros = &plan.zeros;
        unsigned tail_prot = 0;
        int exec_vmo = 0;
        while (cur < end_old) {
            struct movable *m = private_maps;
            while (m && !(m->start <= cur && cur < m->end))
                m = m->next;
            if (!m)
                return -12;
            uintptr_t stop = m->end < end_old ? m->end : end_old;
            if (stop == end_old || keep) {
                zx_info_handle_basic_t info;
                if (zx_object_get_info(m->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
                    return -12;
                if (stop == end_old) {
                    tail_prot = m->prot;
                    exec_vmo = !!(info.rights & ZX_RIGHT_EXECUTE);
                }
                if (keep) {
                    *zeros = remap_zero_node(stop - cur, m->prot, info.rights & ZX_RIGHT_EXECUTE,
                                             cur - src, stop - src);
                    if (!*zeros)
                        return -12;
                    zeros = &(*zeros)->next;
                }
            }
            struct movable *node = remap_dup_node(m, m->offset + (cur - m->start),
                                                  cur - src, stop - src);
            if (!node)
                return -12;
            *link = node;
            link = &node->next;
            cur = stop;
        }
        if (length > old) {
            plan.tail = remap_zero_node(length - old, tail_prot, exec_vmo, old, length);
            if (!plan.tail)
                return -12;
        }
        view = 0;
        offset = 0;
        prot = tail_prot;
    }
    if ((rc = remap_spans(&plan, first, src, old, length)))
        return rc;
    // SPECIFIC without OVERWRITE is the atomic tail reservation. A collision
    // must leave the neighbour intact, including JIT, heap and sealed VMAs.
    // In-place growth only maps the fresh tail and never touches [src, src+old).
    int inplace = 0;
    if (!fixed && !keep && old && remap_region(src, length, &target) == region) {
        uintptr_t tail_at = 0;
        zx_handle_t tail_vmo = plan.tail ? plan.tail->vmo : view;
        size_t tail_off = plan.tail ? 0 : offset + old;
        if (vma_reserve(vma_count + plan.count + 16)) {
            return -12;
        }
        if (!zx_vmar_map(region, ZX_VM_SPECIFIC | prot, src - origin + old, tail_vmo,
                         tail_off, length - old, &tail_at)) {
            dst = src;
            inplace = 1;
        }
    }
    if (!inplace) {
        if (!(flags & MR_MAYMOVE))
            return -12;
        if (!fixed)
            dst = 0;
        size_t mapped_len = 0;
        if (shared) {
            rc = fixed ? zx_vmar_map(dest, ZX_VM_SPECIFIC_OVERWRITE | prot, dst - target,
                                     view, offset, length, &dst)
                       : map_guest(prot, 0, view, offset, length, &dst);
            if (rc)
                return remap_map_error(rc);
            mapped_len = length;
        } else {
            if ((rc = remap_map_private_segments(&plan, fixed, dest, target, &dst, &mapped_len)))
                return rc;
        }
        zx_handle_t dst_region = dest;
        if (!fixed) {
            uintptr_t tmp_origin = 0;
            zx_handle_t r = remap_region(dst, mapped_len, &tmp_origin);
            dst_region = r ? r : arena;
        }
        if (keep && !shared)
            rc = remap_reset_source(&plan, region, src, origin, old);
        else if (old && !keep && zx_vmar_unmap(region, src, old))
            rc = -12;
        if (rc) {
            remap_discard(dst_region, dst, mapped_len);
            return rc;
        }
    }
    if (inplace) {
        // remap_spans retained the last source label and shared handle,
        // including any subrange offset. Transfer those references to the
        // new tail, just as the moving path does for the complete mapping.
        struct vma_region tail = plan.spans[--plan.count];
        tail.offset += old - tail.start;
        tail.start = src + old;
        tail.end = src + length;
        size_t tail_pos = vma_forget(tail.start, tail.end);
        vma_insert(tail_pos, tail);
        update_private(src + old, length - old, -1);
        remap_install(&plan.tail, dst);
        return dst;
    }
    if (old && (!keep || !shared))
        ro_seal_unmap(src, old);
    if (old && !keep) {
        vma_forget(src, src + old);
        if (!shared)
            update_private(src, old, -1);
    }
    update_private(dst, length, -1);
    size_t at = vma_forget(dst, dst + length);
    for (size_t j = 0; j < plan.count; ++j) {
        struct vma_region r = plan.spans[j];
        r.start += dst;
        r.end += dst;
        vma_insert(at++, r);
    }
    plan.count = 0;
    remap_install(&plan.moved, dst);
    remap_install(&plan.tail, dst);
    return dst;
}
