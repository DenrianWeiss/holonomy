// SPDX-License-Identifier: GPL-2.0-only
// BC_ACQUIRE/RELEASE, BC_INCREFS/DECREFS are per imported object. Each
// buffer also owns temporary strong references until BC_FREE_BUFFER.
// A parcel can contain multiple copies of a handle, or no handles at all.
struct import_lease {
    unsigned count;
#ifdef FL_BINDER_REMOTE_REFS
    unsigned returned_count;
    zx_handle_t *returned;
#endif
    uint32_t ids[];
};
static struct import_lease *buffer_leases[BINDER_UNITS];
static void retire_watch(unsigned id);

static void release_import(unsigned i) {
    struct binder_import *ref = &imports[i];
    if (ref->strong || ref->buffers)
        return;
#ifdef FL_BINDER_REMOTE_REFS
    if (ref->peers[0]) {
        zx_handle_close(ref->peers[0]);
        ref->peers[0] = 0;
    }
    if (!ref->weak && ref->peers[1])
        zx_handle_close(ref->peers[1]);
#endif
    if (ref->weak)
        return;
    retire_watch(ref->id);
    --imported_count;
    memmove(ref, ref + 1, (imported_count - i) * sizeof *ref);
}
static int retain_parcel_handle(struct import_lease **lease, unsigned slots,
                                unsigned id, unsigned flags) {
    if (!id)
        return 0;
    if (!*lease) {
        *lease = calloc(1, sizeof **lease + slots * sizeof(uint32_t));
        if (!*lease)
            return -ENOMEM;
    }
    if ((*lease)->count >= slots)
        return -EINVAL;
    int rc = import_handle(id, flags);
    if (rc)
        return rc;
    struct binder_import *ref = &imports[import_position(id)];
    if (ref->buffers == UINT32_MAX)
        return -EOVERFLOW;
    ++ref->buffers;
    (*lease)->ids[(*lease)->count++] = id;
    return 0;
}
static void release_lease(struct import_lease **lease) {
    struct import_lease *list = *lease;
    if (!list)
        return;
    while (list->count) {
        unsigned id = list->ids[--list->count], i = import_position(id);
        if (i < imported_count && imports[i].id == id && imports[i].buffers) {
            --imports[i].buffers;
            release_import(i);
        }
    }
#ifdef FL_BINDER_REMOTE_REFS
    if (list->returned_count)
        zx_handle_close_many(list->returned, list->returned_count);
    free(list->returned);
#endif
    free(list);
    *lease = NULL;
}
static int change_import(unsigned cmd, unsigned id) {
    if (!id)
        return 0; // manager lifetime belongs to its context endpoint
    unsigned i = import_position(id);
    if (i == imported_count || imports[i].id != id)
        return -EINVAL;
    struct binder_import *ref = &imports[i];
    int strong = cmd == 0x40046305 || cmd == 0x40046306;
    uint32_t *count = strong ? &ref->strong : &ref->weak;
    if (cmd == 0x40046304 || cmd == 0x40046305) {
        if (strong && !ref->strong && !ref->buffers)
            return -EINVAL;
        if (*count == UINT32_MAX)
            return -EOVERFLOW;
        ++*count;
    } else {
        if ((cmd != 0x40046306 && cmd != 0x40046307) || !*count)
            return -EINVAL;
        --*count;
        release_import(i);
    }
    return 0;
}
static int strong_import(unsigned id) {
    if (!id)
        return 1;
    unsigned i = import_position(id);
    return i < imported_count && imports[i].id == id &&
           (imports[i].strong || imports[i].buffers);
}
