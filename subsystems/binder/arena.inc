// SPDX-License-Identifier: GPL-2.0-only
// Offsets are relative to the read-only receiver mapping. Only the first
// unit of a live extent has a length, so interior pointers cannot free it.
// The runner holds the guest lock from selection through copyout and commit.
enum { BINDER_UNIT = 256, BINDER_UNITS = 4 * 1024 * 1024 / BINDER_UNIT };
struct binder_arena {
    unsigned limit, live;
    uint16_t spans[BINDER_UNITS];
};
static void arena_init(struct binder_arena *a, size_t bytes) {
    memset(a, 0, sizeof *a);
    size_t units = bytes / BINDER_UNIT;
    a->limit = units < BINDER_UNITS ? units : BINDER_UNITS;
}
static size_t arena_find(const struct binder_arena *a, size_t bytes) {
    if (bytes > a->limit * BINDER_UNIT)
        return SIZE_MAX;
    unsigned want = bytes ? (bytes + BINDER_UNIT - 1) / BINDER_UNIT : 1;
    unsigned run = 0;
    for (unsigned i = 0; i < a->limit;) {
        if (a->spans[i]) {
            run = 0;
            i += a->spans[i];
        } else {
            ++i;
            if (++run == want)
                return (i - want) * BINDER_UNIT;
        }
    }
    return SIZE_MAX;
}
static void arena_commit(struct binder_arena *a, size_t offset, size_t bytes) {
    a->spans[offset / BINDER_UNIT] = bytes ? (bytes + BINDER_UNIT - 1) / BINDER_UNIT : 1;
    ++a->live;
}
static int arena_free(struct binder_arena *a, uintptr_t offset) {
    if (offset % BINDER_UNIT || offset / BINDER_UNIT >= a->limit || !a->spans[offset / BINDER_UNIT])
        return -22;
    a->spans[offset / BINDER_UNIT] = 0;
    --a->live;
    return 0;
}
