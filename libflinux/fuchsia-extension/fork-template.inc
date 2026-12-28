// SPDX-License-Identifier: GPL-2.0-only
// AppSpawn's untracked ELF and arena segments would otherwise be copied
// eagerly into every child's snapshot. Keep a single immutable parent
// template, taken before descriptors, credentials and fd tables are saved.
// The guest gate serializes fork and exec. No guest address is cached.
enum { FORK_CHUNK = 65536, FORK_PAGE = 4096 };
struct fork_template {
    zx_handle_t vmo;
    size_t start, end;
    uintptr_t view;
};
static struct fork_template spawn_template;
struct fork_compare {
    unsigned char live[FORK_CHUNK], prior[FORK_CHUNK];
};
static void fork_template_reset(void) {
    if (spawn_template.view)
        zx_vmar_unmap(zx_vmar_root_self(), spawn_template.view,
                      spawn_template.end - spawn_template.start);
    if (spawn_template.vmo)
        zx_handle_close(spawn_template.vmo);
    spawn_template = (struct fork_template){0};
}
static void fork_template_seed(zx_handle_t v, size_t start, size_t end) {
    zx_handle_t seed;
    if (spawn_template.vmo || end <= start || end > (64UL << 20))
        return;
    if (zx_vmo_create_child(v, ZX_VMO_CHILD_SNAPSHOT, 0, end, &seed))
        return;
    spawn_template = (struct fork_template){seed, start, end, 0};
    // Map only the immutable payload, never descriptors or guest memory.
    uintptr_t view;
    if (!((start | end) & (FORK_PAGE - 1)) &&
        !zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ, 0, seed, start, end - start, &view))
        spawn_template.view = view;
}
static size_t fork_template_open(zx_handle_t *v, size_t start) {
    if (!spawn_template.vmo || spawn_template.start != start)
        return 0;
    zx_handle_t child;
    if (zx_vmo_create_child(spawn_template.vmo, ZX_VMO_CHILD_SNAPSHOT | ZX_VMO_CHILD_RESIZABLE,
                            0, spawn_template.end, &child))
        return 0;
    zx_handle_close(*v);
    *v = child;
    return spawn_template.end;
}
// The writer visits each disjoint payload interval once in increasing
// order. Until first write it equals the immutable seed in every COW
// child. If mapping failed, read the child directly. Use the same single
// fault-checked sample to compare and write. Never elide based on a hash,
// an address or a VMO identity. Coalesce adjacent changed pages.
static int fork_template_copy(zx_handle_t v, const unsigned char *src, size_t at,
                              size_t bytes, size_t end, struct fork_compare *buf,
                              size_t *reused) {
    while (bytes && at < end && buf) {
        size_t n = bytes < FORK_CHUNK ? bytes : FORK_CHUNK;
        if (n > end - at)
            n = end - at;
        const unsigned char *prior = buf->prior;
        if (spawn_template.view && at >= spawn_template.start && end <= spawn_template.end)
            prior = (const unsigned char *)spawn_template.view + (at - spawn_template.start);
        else if (zx_vmo_read(v, buf->prior, at, n))
            break;
        if (__arch_copy_from_user(buf->live, src, n))
            break;
        size_t run = 0;
        for (size_t i = 0; i < n; i += FORK_PAGE) {
            size_t span = n - i < FORK_PAGE ? n - i : FORK_PAGE;
            if (memcmp(prior + i, buf->live + i, span))
                continue;
            if (i > run) {
                int rc = zx_vmo_write(v, buf->live + run, at + run, i - run);
                if (rc)
                    return rc;
            }
            *reused += span;
            run = i + span;
        }
        if (run < n) {
            int rc = zx_vmo_write(v, buf->live + run, at + run, n - run);
            if (rc)
                return rc;
        }
        at += n;
        src += n;
        bytes -= n;
    }
    return bytes ? zx_vmo_write(v, src, at, bytes) : 0;
}
