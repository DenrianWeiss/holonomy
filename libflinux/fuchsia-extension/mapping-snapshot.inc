#pragma once
// ZX_INFO_PROCESS_MAPS includes the supervisor and VMAR nodes, not just
// Linux VMAs. Do not use vm.max_map_count as a query or fork buffer size.
struct snapshot_storage {
    zx_info_maps_t *maps;
    struct segment *segments;
};
static void free_snapshot_storage(struct snapshot_storage *storage) {
    free(storage->maps);
    free(storage->segments);
}
static int snapshot_maps(struct snapshot_storage *storage, size_t *total) {
    size_t capacity = 0, available;
    for (;;) {
        if (zx_object_get_info(zx_process_self(), ZX_INFO_PROCESS_MAPS, storage->maps,
                               capacity * sizeof *storage->maps, total, &available))
            return 1;
        if (*total == available && available)
            return 0;
        // Allocating the buffer may itself add supervisor mappings.
        if (available <= capacity || available > SIZE_MAX / sizeof *storage->maps / 2)
            return 1;
        capacity = available + available / 2 + 16;
        free(storage->maps);
        storage->maps = calloc(capacity, sizeof *storage->maps);
        if (!storage->maps)
            return 1;
    }
}

// The guest gate serializes changes in these disjoint VMARs. In particular,
// do not count the supervisor's whole ROM mappings or query their resident
// pages on every fork. As in Starnix map_info_cache, start with space for
// the expected walk and retry only the VMAR that overflowed. No mapping
// metadata survives the operation. The result is ordered *within* a VMAR.
static inline int snapshot_vmars(struct snapshot_storage *storage, size_t *total,
                                 const zx_handle_t *regions, size_t count, size_t hint) {
    size_t used = 0;
    size_t capacity = hint > 16384 ? 16384 : hint;
    if (capacity < 128)
        capacity = 128;
    zx_info_maps_t *maps = malloc(capacity * sizeof *maps);
    if (!maps)
        return 1;
    for (size_t i = 0; i < count; ++i) {
        if (!regions[i])
            continue;
        for (;;) {
            size_t actual, available;
            if (zx_object_get_info(regions[i], ZX_INFO_VMAR_MAPS, maps + used,
                                   (capacity - used) * sizeof *maps, &actual, &available) ||
                actual > available || actual > capacity - used)
                goto fail;
            if (actual == available) {
                used += actual;
                break;
            }
            if (available <= capacity - used || available > SIZE_MAX / sizeof *maps - used)
                goto fail;
            size_t need = used + available;
            if (need > (SIZE_MAX / sizeof *maps - 32) / 2)
                goto fail;
            capacity = need + need / 4 + 32;
            zx_info_maps_t *larger = realloc(maps, capacity * sizeof *maps);
            if (!larger)
                goto fail;
            maps = larger;
        }
    }
    if (!used)
        goto fail;
    storage->maps = maps;
    *total = used;
    return 0;
fail:
    free(maps);
    return 1;
}
