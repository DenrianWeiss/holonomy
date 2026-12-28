// SPDX-License-Identifier: GPL-2.0-only
// Sorted by the complete supervisor owner + node ID. The guest lock
// serializes updates and no reference into the array survives a call.
struct binder_import {
    uint32_t id, flags, strong, weak, buffers;
#ifdef FL_BINDER_REMOTE_REFS
    zx_handle_t peers[2]; // strong, weak
#endif
};
static struct binder_import *imports;
static unsigned imported_count, imported_capacity;
static unsigned import_position(unsigned id) {
    unsigned lo = 0, hi = imported_count;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        if (imports[mid].id < id)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
static int known(unsigned id) {
    unsigned i = import_position(id);
    return !id || (i < imported_count && imports[i].id == id);
}
static int accepts_fds(unsigned id) {
    unsigned i = import_position(id);
    return i < imported_count && imports[i].id == id && (imports[i].flags & 0x100);
}
static int import_handle(unsigned id, unsigned flags) {
    unsigned i = import_position(id);
    // Handle zero addresses the manager. Duplicate imports must not alter
    // the original node's permission to receive file descriptors.
    if (!id || (i < imported_count && imports[i].id == id))
        return 0;
    if (imported_count == imported_capacity) {
        if (imported_capacity == 65536)
            return -28;
        unsigned next = imported_capacity ? imported_capacity * 2 : 64;
        struct binder_import *p = realloc(imports, next * sizeof *imports);
        if (!p)
            return -12;
        imports = p;
        imported_capacity = next;
    }
    memmove(&imports[i + 1], &imports[i], (imported_count - i) * sizeof *imports);
    imports[i] = (struct binder_import){.id = id, .flags = flags};
    ++imported_count;
    return 0;
}
