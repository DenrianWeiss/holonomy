// One handle per source even when MAP_FIXED or RELRO punches holes.
// Keep the original start for VMO offsets and ROM restoration.
struct ro_run {
    uintptr_t start, end;
    struct ro_run *next;
};
struct ro_source {
    struct ro_source *next, *hash_next;
    uintptr_t start, end;
    zx_koid_t koid;
    zx_handle_t vmo;
    const unsigned char *rom;
    size_t available;
    struct ro_run live;
    unsigned direct_rom;
};
static struct ro_source *ro_sources;
// Index the same sources under the guest VM gate. A koid can have
// multiple intervals. Keep newest first and still check the live runs.
static struct ro_source *ro_by_koid[1024];
static struct ro_source **ro_bucket(uint64_t koid) {
    return &ro_by_koid[(koid * 11400714819323198485ULL) >> 54];
}
static void ro_unindex(struct ro_source *s) {
    struct ro_source **slot = ro_bucket(s->koid);
    while (*slot != s)
        slot = &(*slot)->hash_next;
    *slot = s->hash_next;
}
// Fork restores in increasing order. A conservative high watermark
// avoids scanning every preceding segment on each insert.
static uintptr_t ro_high;
static void ro_insert(struct ro_source *s) {
    s->live = (struct ro_run){s->start, s->end, NULL};
    if (s->end > ro_high)
        ro_high = s->end;
    struct ro_source **bucket = ro_bucket(s->koid);
    s->hash_next = *bucket;
    *bucket = s;
    s->next = ro_sources;
    ro_sources = s;
}
static int ro_covers(const struct ro_source *s, uintptr_t addr, size_t size) {
    for (const struct ro_run *r = &s->live; r; r = r->next)
        if (addr >= r->start && addr < r->end && size <= r->end - addr)
            return 1;
    return 0;
}
// The kernel mapping must still agree with the retained VMO, including
// the original offset after a partial overwrite or unmap.
static const struct ro_source *ro_lookup(uint64_t koid, uintptr_t addr, size_t off, size_t size) {
    for (const struct ro_source *s = *ro_bucket(koid); s; s = s->hash_next)
        if (s->koid == koid && addr >= s->start && off == addr - s->start &&
            ro_covers(s, addr, size))
            return s;
    return NULL;
}
static void ro_seal_unmap(uintptr_t start, size_t size) {
    if (!size || start >= ro_high)
        return;
    uintptr_t end = size > UINTPTR_MAX - start ? UINTPTR_MAX : start + size;
    for (struct ro_source **p = &ro_sources; *p;) {
        struct ro_source *s = *p;
        if (s->end <= start || s->start >= end) {
            p = &s->next;
            continue;
        }
        struct ro_run *head = &s->live;
        for (struct ro_run **q = &head; *q && (*q)->start < end;) {
            struct ro_run *r = *q;
            if (r->end <= start) {
                q = &r->next;
            } else if (r->start >= start && r->end <= end) {
                *q = r->next;
                if (r != &s->live)
                    free(r);
            } else if (r->start >= start) {
                r->start = end;
                break;
            } else {
                if (r->end > end) {
                    // On allocation failure the right fragment loses only
                    // the cached provenance. Fork falls back to SNAP_COPY.
                    struct ro_run *tail = malloc(sizeof *tail);
                    if (tail) {
                        *tail = (struct ro_run){end, r->end, r->next};
                        r->next = tail;
                    }
                }
                r->end = start;
                q = &r->next;
            }
        }
        if (!head) {
            *p = s->next;
            ro_unindex(s);
            zx_handle_close(s->vmo);
            free(s);
            continue;
        }
        if (head != &s->live) {
            s->live = *head;
            free(head);
        }
        p = &s->next;
    }
    if (!ro_sources)
        ro_high = 0;
}
static struct ro_source *ro_take(zx_handle_t v, uintptr_t start, size_t size) {
    if (!size || start > UINTPTR_MAX - size) {
        zx_handle_close(v);
        return NULL;
    }
    ro_seal_unmap(start, size);
    zx_info_handle_basic_t info;
    if (zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
        zx_handle_close(v);
        return NULL;
    }
    struct ro_source *s = malloc(sizeof *s);
    if (!s) {
        zx_handle_close(v);
        return NULL;
    }
    *s = (struct ro_source){.start = start, .end = start + size, .koid = info.koid, .vmo = v};
    ro_insert(s);
    return s;
}
void take_file_mapping(zx_handle_t v, uintptr_t start, size_t size) {
    ro_take(v, start, size);
}
int snapshot_file_copy(uint64_t koid, uintptr_t addr, size_t off, size_t size, uint32_t *out) {
    const struct ro_source *s = ro_lookup(koid, addr, off, size);
    if (!s)
        return 0;
    // A private disk clone has an immutable pager ancestor. Snapshot
    // its modified pages (including the zeroed EOF tail) on each fork.
    int rc = zx_vmo_create_child(s->vmo, ZX_VMO_CHILD_SNAPSHOT, off, size, out);
    if (rc == ZX_ERR_NOT_SUPPORTED)
        rc = zx_vmo_create_child(s->vmo, ZX_VMO_CHILD_SNAPSHOT_MODIFIED, off, size, out);
    return rc ? -12 : 1;
}
