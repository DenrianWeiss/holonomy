// SPDX-License-Identifier: GPL-2.0-only
// ld-musl 8fe2a2d6, je_arena_dalloc_small +0xbb4d4..0xbb4fc. No payload
// or allocator secrets in logs. Read through the retained VMO only if
// identity AND offset match the live VMAR. The guest gate protects mapping
// lifetime but another running guest thread can still modify the bytes.
static int slab_word(uintptr_t p, const struct snapshot_storage *view, size_t count,
                     uint64_t *word) {
    if ((p & 7) || !inside(p & ~4095UL, 4096))
        return 0;
    for (const struct movable *a = private_maps; a; a = a->next) {
        if (p < a->start || p >= a->end)
            continue;
        zx_info_handle_basic_t info;
        if (zx_object_get_info(a->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
            return 0;
        for (size_t i = 0; i < count; ++i) {
            const zx_info_maps_t *m = &view->maps[i];
            if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || p - m->base >= m->size)
                continue;
            uint64_t off = a->offset + (p - a->start);
            return info.koid == m->u.mapping.vmo_koid &&
                   off == m->u.mapping.vmo_offset + (p - m->base) &&
                   !zx_vmo_read(a->vmo, word, off, sizeof *word);
        }
        return 0;
    }
    return 0;
}
static void diag_slab(const uint64_t *x, uintptr_t ld,
                      const struct snapshot_storage *view, size_t count) {
    if (x[20] > UINT32_MAX || x[21] > UINTPTR_MAX - 64 || x[27] != x[21] + 64 ||
        x[26] != x[20] >> 3 || x[27] > UINTPTR_MAX - (x[26] & 0x1ffffff8))
        return;
    uintptr_t bitmap = x[27] + (x[26] & 0x1ffffff8);
    uint64_t mask = UINT64_C(1) << (x[20] & 63);
    uint64_t before, after, backing, guard, head;
    int first = !ffrt_read(&before, bitmap, sizeof before);
    int vmo = slab_word(bitmap, view, count, &backing);
    int last = !ffrt_read(&after, bitmap, sizeof after);
    // +0xbb50c..+0xbb524 stamps the freed object's first word.
    int stamp = slab_word(x[22], view, count, &head) &&
                !__arch_copy_from_user(&guard, (void *)(ld + 0x4256b8), sizeof guard)
                    ? head == ((guard ^ x[22]) | UINT64_C(0x6b6b000000000000)) : -1;
    diag_print("FL_ALLOC_BITMAP index=%u free=%d vmo_free=%d stable=%d match=%d stamp=%d\n",
               (unsigned)x[20], first ? !!(before & mask) : -1, vmo ? !!(backing & mask) : -1,
               first && last ? before == after : -1, first && vmo ? before == backing : -1, stamp);
}
