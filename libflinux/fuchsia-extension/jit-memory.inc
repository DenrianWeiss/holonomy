// SPDX-License-Identifier: GPL-2.0-only
// HM ulibs/include/libmem/flags.h calls 0x1000 MFLAG_MAP_JIT. Ark's
// ecmascript/mem/jit_fort.cpp passes this to PageMap for both its normal
// and huge anonymous arenas. Linux ELF file mappings use the same bit as
// the obsolete MAP_EXECUTABLE hint. They keep their regular file checks.
enum { HM_MAP_JIT = 0x1000, HM_MAP_ANON = 0x20, HM_MAP_PRIVATE = 2 };
static int jitfort_anonymous(unsigned flags) {
    return (flags & (HM_MAP_ANON | HM_MAP_JIT)) == (HM_MAP_ANON | HM_MAP_JIT);
}

// Like liblinux/arch/liblinux/mm/mmap.c, check map kind and policy before
// handing the request to the PAL. In particular, a failed MAP_FIXED must
// never replace an existing mapping. A process-wide zx_vmar_protect is not
// a substitute for SWITCH_IN on one thread.
static int jitfort_prepare_map(unsigned flags, unsigned prot, uint64_t offset) {
    if ((flags & 0xf) != HM_MAP_PRIVATE || offset)
        return -22;
    int rc = guest_jitfort_authorize(1); // JITFORT_ENCAPS_EXECUTABLE
    if (rc)
        return rc;
    if ((prot & ZX_VM_PERM_EXECUTE) && ((flags & 16) || !(prot & ZX_VM_PERM_READ)))
        return -95;
    return 0;
}

// One child VMAR per Ark arena. Its normal view never has write permission.
// Only the board's per-thread address space gets the writable COW view.
struct jit_area {
    struct guest_jit_view view;
    struct guest_jit_space *space;
    zx_handle_t region, committed;
    uint64_t generation;
    struct jit_area *next;
};
static struct jit_area *jit_areas;
int guest_jit_mapped(void) { return jit_areas != NULL; }

static void jit_discard_area(struct jit_area *a) {
    if (a->region) {
        zx_vmar_destroy(a->region);
        zx_handle_close(a->region);
    }
    if (a->committed)
        zx_handle_close(a->committed);
    free(a);
}
static void jit_remove_area(struct jit_area **p) {
    struct jit_area *a = *p;
    *p = a->next;
    vma_forget(a->view.address, a->view.address + a->view.size);
    jit_discard_area(a);
}
void guest_jit_release(struct guest_jit_space *space) {
    if (space->writer)
        return;
    struct jit_area **p = &jit_areas;
    while (*p) {
        if ((*p)->space == space)
            jit_remove_area(p);
        else
            p = &(*p)->next;
    }
}
static int jit_area_authorize(void *ctx, unsigned permission) {
    struct jit_area *a = ctx;
    return a->space->authorize(permission);
}
static int jit_area_verify(void *ctx, uint32_t vmo, size_t size) {
    struct jit_area *a = ctx;
    return a->space->windows->verify(a->view.address, vmo, size);
}
static struct guest_jit_policy jit_area_policy(struct jit_area *a) {
    return (struct guest_jit_policy){jit_area_authorize, jit_area_verify, a};
}
long guest_jit_reserve(struct guest_jit_space *space, size_t size) {
    if (!space || !space->authorize || !space->windows || !space->windows->enter ||
        !space->windows->leave || !space->windows->verify)
        return -95;
    if (space->writer)
        return -16;
    if (!arena || !size || size > arena_capacity || (size & 4095))
        return -22;
    struct jit_area *a = calloc(1, sizeof *a);
    if (!a)
        return -12;
    a->space = space;
    a->view.size = size;
    struct guest_jit_policy policy = jit_area_policy(a);
    int rc = jit_publish_authorize(&policy);
    if (rc) {
        free(a);
        return rc;
    }
    unsigned flags = ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_EXECUTE | ZX_VM_CAN_MAP_SPECIFIC;
    if (!(size & (size - 1)) && size <= (1UL << 32))
        flags |= (unsigned)__builtin_ctzl(size) << ZX_VM_ALIGN_BASE;
    if (vma_reserve(vma_count + 3) ||
        zx_vmar_allocate(arena, flags, 0, size, &a->region, &a->view.address) ||
        zx_vmo_create(size, 0, &a->committed)) {
        jit_discard_area(a);
        return -12;
    }
    uintptr_t mapped;
    if (zx_vmar_map(a->region, ZX_VM_SPECIFIC | ZX_VM_PERM_READ, 0,
                    a->committed, 0, size, &mapped)) {
        jit_discard_area(a);
        return -12;
    }
    a->next = jit_areas;
    jit_areas = a;
    vma_record(mapped, size, 0, 0, NULL);
    return mapped;
}
// The guest gate serializes publication, not code generation. Each active
// thread has private COW views; untouched pages remain shared with the base.
// Arena layout is pinned while any writer is attached.
struct jit_edit {
    struct guest_jit_view view;
    struct jit_area *area;
    uint64_t based_on;
    zx_handle_t pending;
    struct jit_edit *next;
};
struct guest_jit_writer {
    unsigned slot;
    struct jit_edit *edits;
    struct guest_jit_writer *next;
};
static struct guest_jit_writer **jit_writer_slot(struct guest_jit_space *space, unsigned slot) {
    struct guest_jit_writer **p = &space->writer;
    while (*p && (*p)->slot != slot)
        p = &(*p)->next;
    return p;
}
int guest_jit_active(struct guest_jit_space *space, unsigned slot) {
    return *jit_writer_slot(space, slot) != NULL;
}
static void jit_close_views(struct guest_jit_writer *w) {
    for (struct jit_edit *e = w->edits; e; e = e->next)
        if (e->view.staging) {
            zx_handle_close(e->view.staging);
            e->view.staging = 0;
        }
}
static void jit_drop_writer(struct guest_jit_writer *w) {
    jit_close_views(w);
    while (w->edits) {
        struct jit_edit *e = w->edits;
        w->edits = e->next;
        if (e->pending)
            zx_handle_close(e->pending);
        free(e);
    }
    free(w);
}
int guest_jit_enter(struct guest_jit_space *space, unsigned slot) {
    if (!slot || !space->windows || !space->authorize)
        return -22;
    if (guest_jit_active(space, slot))
        return -16;
    struct guest_jit_writer *w = calloc(1, sizeof *w);
    if (!w)
        return -12;
    w->slot = slot;
    int rc = 0;
    for (struct jit_area *a = jit_areas; a; a = a->next) {
        if (a->space != space)
            continue;
        struct guest_jit_policy policy = jit_area_policy(a);
        rc = jit_publish_authorize(&policy);
        if (rc)
            break;
        struct jit_edit *e = calloc(1, sizeof *e);
        if (!e) {
            rc = -12;
            break;
        }
        e->area = a;
        e->based_on = a->generation;
        e->view = a->view;
        e->next = w->edits;
        e->view.next = e->next ? &e->next->view : NULL;
        w->edits = e;
        if (zx_vmo_create_child(a->committed, ZX_VMO_CHILD_SNAPSHOT, 0,
                                a->view.size, &e->pending) ||
            zx_handle_duplicate(e->pending, ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP,
                                &e->view.staging)) {
            rc = -12;
            break;
        }
    }
    if (!rc)
        rc = space->windows->enter(slot, w->edits ? &w->edits->view : NULL);
    if (rc)
        jit_drop_writer(w);
    else {
        w->next = space->writer;
        space->writer = w;
    }
    return rc;
}
// Nothing executable is mapped until the board has closed the window,
// verified the frozen copy and rechecked both grants. Flush the same
// object before replacing the old RX mapping. The per-thread view is
// already gone on all errors after leave, including a revoked grant.
static int jit_commit_area(struct jit_edit *e) {
    struct jit_area *a = e->area;
    // The verifier signs the whole arena, so merging even non-overlapping
    // edits from an old base would invalidate that integrity decision.
    if (e->based_on != a->generation)
        return -11;
    struct guest_jit_image image = {.policy = jit_area_policy(a), .staging = e->pending,
        .bytes = a->view.size, .span = a->view.size};
    zx_handle_t executable;
    int rc = jit_verified_exec(&image, &executable);
    if (rc)
        return rc;
    // Starnix MemoryManager::force_write_memory uses CACHE_SYNC. Operate on
    // the immutable object directly so a large sparse arena need not be
    // temporarily mapped and faulted in. Some SDKs require extra VMO rights
    // for range operations; use a read-only cache view on those kernels.
    uintptr_t mapped;
    rc = zx_vmo_op_range(executable, ZX_VMO_OP_CACHE_SYNC, 0, image.span, NULL, 0);
    if (rc == ZX_ERR_ACCESS_DENIED || rc == ZX_ERR_NOT_SUPPORTED) {
        uintptr_t tmp;
        if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ, 0, executable,
                        0, image.span, &tmp)) {
            zx_handle_close(executable);
            return -12;
        }
        rc = zx_cache_flush((void *)tmp, image.span,
                            ZX_CACHE_FLUSH_DATA | ZX_CACHE_FLUSH_INSN);
        zx_vmar_unmap(zx_vmar_root_self(), tmp, image.span);
    }
    if (!rc)
        rc = zx_vmar_map(a->region, ZX_VM_SPECIFIC_OVERWRITE | ZX_VM_PERM_READ |
                         ZX_VM_PERM_EXECUTE, 0, executable, 0, image.span, &mapped);
    zx_handle_close(executable);
    if (rc)
        return -5;
    zx_handle_close(a->committed);
    a->committed = e->pending;
    e->pending = 0;
    ++a->generation;
    return 0;
}
int guest_jit_leave(struct guest_jit_space *space, unsigned slot, int discard) {
    struct guest_jit_writer **p = jit_writer_slot(space, slot);
    if (!slot || !*p)
        return -22;
    uintptr_t dirty = 0;
    int rc = space->windows->leave(slot, &dirty);
    if (rc)
        return rc;
    struct guest_jit_writer *w = *p;
    *p = w->next;
    jit_close_views(w);
    if (dirty && !discard) {
        rc = -22;
        for (struct jit_edit *e = w->edits; e; e = e->next)
            if (e->view.address == dirty) {
                rc = jit_commit_area(e);
                break;
            }
    }
    jit_drop_writer(w);
    return rc;
}
static int jit_overlap(const struct guest_jit_view *v, uintptr_t addr, size_t size) {
    return addr < v->address ? size > v->address - addr : addr - v->address < v->size;
}
// Check both ends of replacements before ordinary VMA bookkeeping.
static int jit_guard(long nr, const uint64_t *x, long *result) {
    if (!jit_areas || !(nr == FL_mmap || nr == FL_mprotect || nr == FL_munmap ||
                         nr == FL_mremap || nr == FL_madvise || nr == FL_brk))
        return 0;
    if (nr == FL_mmap && !(x[3] & 16))
        return 0;
    uintptr_t addr = nr == FL_madvise ? x[0] & 0x00ffffffffffffffUL : x[0];
    size_t bytes = x[1];
    if (nr == FL_brk) {
        uintptr_t end = base + arena_capacity / 2 + heap_bytes;
        if (addr >= end || addr < base + arena_capacity / 2)
            return 0;
        bytes = end - addr;
    }
    for (struct jit_area **p = &jit_areas; *p; p = &(*p)->next) {
        struct jit_area *a = *p;
        if (!jit_overlap(&a->view, addr, bytes) &&
            !(nr == FL_mremap && (x[3] & 2) && jit_overlap(&a->view, x[4], x[2])))
            continue;
        if (nr == FL_munmap && addr == a->view.address && bytes == a->view.size) {
            if (a->space->writer)
                *result = -16;
            else {
                jit_remove_area(p);
                *result = 0;
            }
        } else
            *result = nr == FL_brk ? (long)(base + arena_capacity / 2 + heap_bytes) : -13;
        return 1;
    }
    return 0;
}
