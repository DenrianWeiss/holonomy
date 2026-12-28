#include "../virtio-block/package-shards.h"
extern zx_handle_t guest_volume;
struct fork_disk {
    uint64_t bytes;
    zx_handle_t part[2 * FL_ROM_SHARDS];
    unsigned used;
};
static void fork_disk_close(struct fork_disk *disk) {
    for (unsigned i = 0; i < 2 * FL_ROM_SHARDS; ++i)
        if (disk->part[i])
            zx_handle_close(disk->part[i]);
}
static zx_handle_t fork_disk_part(struct fork_disk *disk, struct segment m) {
    if ((m.perms != ZX_VM_PERM_READ && m.perms != (ZX_VM_PERM_READ | ZX_VM_PERM_EXECUTE)) ||
        !m.size || ((m.data | m.size) & 4095))
        return 0;
    if (!disk->bytes && zx_vmo_get_size(guest_volume, &disk->bytes))
        return 0;
    if (m.data > disk->bytes || m.size > disk->bytes - m.data)
        return 0;
    unsigned exec = !!(m.perms & ZX_VM_PERM_EXECUTE);
    unsigned idx = 2 * rom_stripe(m.data) + exec;
    if (!disk->part[idx]) {
        zx_handle_t part = volume_restore(m.data, disk->bytes);
        if (!part)
            return 0;
        if (exec && zx_vmo_replace_as_executable(part, ZX_HANDLE_INVALID, &part))
            return 0;
        disk->part[idx] = part;
        ++disk->used;
    }
    return disk->part[idx];
}
static size_t fork_map_offset(struct segment m) {
    if (m.shared == SNAP_PARAMETER || m.shared == SNAP_DISK)
        return m.data;
    return m.shared == SNAP_STACK ? m.offset : 0;
}

struct fork_map_ref {
    uintptr_t vmar;
    unsigned flags;
    zx_handle_t part;
    size_t offset, vmo_off, size;
};
static inline int fork_map_run_join(const struct fork_map_ref *run,
                                    const struct fork_map_ref *next) {
    if (!next->part || next->part != run->part || next->vmar != run->vmar ||
        next->flags != run->flags)
        return 0;
    if ((run->offset | run->vmo_off | run->size | next->offset | next->vmo_off |
         next->size) & 4095)
        return 0;
    if (run->size > SIZE_MAX - run->offset || run->size > SIZE_MAX - run->vmo_off ||
        next->size > SIZE_MAX - run->size)
        return 0;
    return next->offset == run->offset + run->size &&
           next->vmo_off == run->vmo_off + run->size;
}
static inline unsigned fork_map_run_len(const struct fork_map_ref *refs,
                                        const unsigned char *shared, unsigned count,
                                        unsigned start) {
    if (start >= count || !shared[start])
        return 1;
    struct fork_map_ref run = refs[start];
    unsigned n = 1;
    while (start + n < count && shared[start + n] &&
           fork_map_run_join(&run, &refs[start + n])) {
        run.size += refs[start + n].size;
        ++n;
    }
    return n;
}
