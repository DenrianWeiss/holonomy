#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdatomic.h>
#include "device.h"
#include "policy.h"
#include "storage-path.h"
#include "fl_abi.h"
#include "hub.h"
#include "guest.h"
#include "bbox.h"
#include "ashmem.h"
#include "dma.h"
#include "fbdev.h"
#include <zircon/process.h>
#include <zircon/syscalls/object.h>
#include <zircon/syscalls.h>

#include "prelink-layout.h"
#include "rom-copy.inc"
zx_handle_t fl_haplib_snapshot(const struct file *, size_t, size_t) __attribute__((weak));
void fl_haplib_map_result(const struct file *, unsigned, long) __attribute__((weak));
int ws_shared_mmap_prepare(const struct file *file, unsigned type, uint64_t voff, uint64_t len)
    __attribute__((weak));
void fl_workspace_vmo_size_sync(const struct file *file, uint64_t size) __attribute__((weak));
static size_t arena_capacity = FL_ARENA_MAX;
static uintptr_t base;
static zx_handle_t arena, low;
static uintptr_t low_start, low_end;
static int low_range(uintptr_t a, size_t n) {
    return !(a & 4095) && a >= low_start && a < low_end && n <= low_end - a;
}
// Ark requests a heap below 4 GiB. Honor address hints in a separate
// guest VMAR without letting a fixed mmap replace supervisor mappings.
static void reserve_low(void) {
    zx_info_vmar_t root;
    if (zx_object_get_info(zx_vmar_root_self(), ZX_INFO_VMAR, &root, sizeof root, NULL, NULL))
        return;
    // The runner's loader and stack are randomized. An unrelated mapping
    // below 4 GiB must not prevent Ark from using the rest of that range.
    const unsigned flags = ZX_VM_SPECIFIC | ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE |
                           ZX_VM_CAN_MAP_EXECUTE | ZX_VM_CAN_MAP_SPECIFIC;
    // V8 reserves the low 32-bit range in one PROT_NONE mapping. Prefer
    // the whole range above mmap_min_addr, retaining the compact fallback.
    uintptr_t floor = root.base > 65536 ? root.base : 65536;
    if (floor < (1UL << 32) && !zx_vmar_allocate(zx_vmar_root_self(), flags,
            floor - root.base, (1UL << 32) - floor, &low, &low_start)) {
        low_end = 1UL << 32;
        return;
    }
    for (size_t span = 2UL << 30; span >= 512UL << 20; span /= 2) {
        for (uintptr_t at = 64UL << 20; at + span <= 1UL << 32; at += 64UL << 20) {
            if (at < root.base)
                continue;
            if (zx_vmar_allocate(zx_vmar_root_self(), flags, at - root.base, span, &low,
                                 &low_start))
                continue;
            low_end = low_start + span;
            char msg[100];
            snprintf(msg, sizeof msg, "FL_LOW start=%lx span=%zu\n", low_start, span);
            zx_debug_write(msg, strlen(msg));
            return;
        }
    }
    low = 0;
}
static int inside(uintptr_t p, size_t len) {
    return len && len <= arena_capacity && p >= base && p - base <= arena_capacity - len && !(p & 4095);
}
#include "mapping-snapshot.inc"
#include "fs28-shm.h"
#include "vma-name.inc"
// For an already range-checked guest address, only this VMAR can back it.
// Retain the full process fallback for older Zircon kernels.
static int snapshot_region(struct snapshot_storage *view, size_t *count, zx_handle_t region) {
    if (region && !snapshot_vmars(view, count, &region, 1, vma_count + 128))
        return 0;
    return snapshot_maps(view, count);
}
// Resolve a non-private futex through both the guest VMA flags and the live
// Zircon mapping.  In particular, MAP_PRIVATE COW snapshots never enter this
// path even when their contents originally came from a shared file.
int guest_shared_futex_word(uintptr_t addr, struct guest_futex_word *out) {
    *out = (struct guest_futex_word){0};
    size_t i = vma_find(addr);
    if (i == vma_count || addr < vmas[i].start || vmas[i].end - addr < 4)
        return 0;
    const struct vma_region *region = &vmas[i];
    if (!(region->flags & VMA_SHARED))
        return 0;
    const struct vma_label *view = region->shared_view ? region->shared_view : region->label;
    int parameter = (region->flags & VMA_FILE) && region->label &&
                    parameter_path(region->label->text);
    struct snapshot_storage snapshot __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count = 0;
    if (snapshot_region(&snapshot, &count, inside(addr & ~4095UL, 4096) ? arena : low))
        return -12;
    const zx_info_maps_t *live = NULL;
    for (size_t n = 0; n < count; ++n) {
        const zx_info_maps_t *m = &snapshot.maps[n];
        if (m->type == ZX_INFO_MAPS_TYPE_MAPPING && addr >= m->base && m->size >= 4 &&
            addr - m->base <= m->size - 4) {
            live = m;
            break;
        }
    }
    if (!live || !live->u.mapping.vmo_koid || !(live->u.mapping.mmu_flags & ZX_VM_PERM_READ) ||
        live->u.mapping.vmo_offset > UINT64_MAX - (addr - live->base))
        return -14;
    if ((!view || !view->inherited) && !parameter)
        return -95;

    zx_handle_t copy = 0;
    uint64_t koid = live->u.mapping.vmo_koid;
    int writable = !!(live->u.mapping.mmu_flags & ZX_VM_PERM_WRITE);
    if (view && view->inherited) {
        zx_info_handle_basic_t info;
        if (zx_object_get_info(view->inherited, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
            info.koid != koid || !(info.rights & ZX_RIGHT_READ))
            return -14;
        zx_rights_t rights = writable ? info.rights : info.rights & ~ZX_RIGHT_WRITE;
        int rc = zx_handle_duplicate(view->inherited, rights, &copy);
        if (rc && (!parameter || rc != ZX_ERR_ACCESS_DENIED))
            return -13;
    }
    if (!copy) {
        // Parameter clients hold non-duplicable read views. Reuse fork's
        // equal-rights exchange while the guest gate protects the source.
        // The registry uses its endpoint lock and does not enter the guest.
        int rc = snapshot_parameter(koid, addr, &copy);
        if (rc <= 0)
            return rc < 0 ? rc : -95;
        zx_info_handle_basic_t info;
        if (zx_object_get_info(copy, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
            info.koid != koid || !(info.rights & ZX_RIGHT_READ)) {
            zx_handle_close(copy);
            return -14;
        }
        if (!writable && (info.rights & ZX_RIGHT_WRITE) &&
            zx_handle_replace(copy, info.rights & ~ZX_RIGHT_WRITE, &copy))
            return -13;
    }
    out->vmo = copy;
    out->koid = koid;
    out->offset = live->u.mapping.vmo_offset + (addr - live->base);
    return 1;
}
int guest_shared_futex_wait(struct guest_futex_word word, int value, uint32_t mask,
                            int64_t deadline, void (*boundary)(int)) {
    return hub_futex_shared_wait(word.vmo, word.koid, word.offset, value, mask, deadline, boundary);
}
int guest_shared_futex_wake(struct guest_futex_word word, uint32_t count, uint32_t mask) {
    return hub_futex_shared_wake(word.vmo, word.koid, word.offset, count, mask);
}
int guest_shared_futex_requeue(struct guest_futex_word source, uint32_t wake_count,
                               struct guest_futex_word destination, uint32_t move_count,
                               const int *expected) {
    return hub_futex_shared_requeue(source.vmo, source.koid, source.offset, wake_count,
                                    destination.vmo, destination.koid, destination.offset,
                                    move_count, expected);
}
int guest_shared_futex_wake_op(struct guest_futex_word first, uint32_t count,
                               struct guest_futex_word second, uint32_t count2, uint32_t encoded) {
    return hub_futex_shared_wake_op(first.vmo, first.koid, first.offset, count,
                                    second.vmo, second.koid, second.offset, count2, encoded);
}
int fl_guest_shared_wake(uintptr_t addr, uint32_t count, uint32_t mask, int *shared) {
    struct guest_vma_info info;
    int present = guest_vma_lookup(addr, &info);
    *shared = present > 0 && info.shared;
    if (!*shared || !count)
        return 0;
    struct guest_futex_word word;
    int rc = guest_shared_futex_word(addr, &word);
    if (rc < 0)
        return rc;
    return rc ? guest_shared_futex_wake(word, count, mask) : 0;
}
static struct vma_label *retain_shared_vmo(zx_handle_t vmo) {
    zx_info_handle_basic_t info;
    zx_handle_t copy = 0;
    if (!vmo || zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &copy))
        return NULL;
    struct vma_label *label = vma_text("");
    if (!label) {
        zx_handle_close(copy);
        return NULL;
    }
    label->parameter = info.koid;
    label->inherited = copy;
    return label;
}
// Pack small mappings together so ASLR does not fragment Ark's large heap
// reservations. The enclosing VMAR remains randomized. Never replace a live
// mapping for an advisory address, including after restoring a fork snapshot.
// Ordinary private anonymous code in an isolated web renderer is distinct
// from HM_MAP_JIT. Let SELinux authorize the allocation, then retain W^X
// even when the Linux caller requests simultaneous write and execute.
static int renderer_code_allowed(void) {
#ifdef FL_CORE_IMAGES
    const char *domain = guest_domain();
    if (strcmp(exe_path, "/system/bin/nwebspawn"))
        return 0;
    int allowed = !strcmp(domain, "u:r:isolated_render:s0") && security_execmem(domain);
    static unsigned noted;
    if (!(noted & (1u << allowed))) {
        noted |= 1u << allowed;
        char line[128];
        snprintf(line, sizeof line, "FL_CODE policy=%.80s allowed=%d\n", domain, allowed);
        zx_debug_write(line, strlen(line));
    }
    return allowed;
#else
    return 0;
#endif
}
static int code_range(uintptr_t addr, size_t size) {
    uintptr_t end = addr + size;
    for (size_t i = vma_find(addr); addr < end; ++i) {
        if (i >= vma_count || addr < vmas[i].start || !(vmas[i].flags & VMA_CODE))
            return 0;
        addr = vmas[i].end;
    }
    return 1;
}
static void code_protection(uintptr_t addr, size_t size, int switching) {
    uintptr_t end = addr + size;
    for (size_t i = vma_find(addr); i < vma_count && vmas[i].start < end; ++i) {
        if (!(vmas[i].flags & VMA_CODE) || !!(vmas[i].flags & VMA_SWITCH) == switching)
            continue;
        if (vmas[i].start < addr)
            i = vma_split(addr);
        if (vmas[i].end > end)
            vma_split(end);
        vmas[i].flags ^= VMA_SWITCH;
    }
}
// Under the VM gate, retry only instruction fetches and write faults in
// an authorized code range. No writable alias and no simultaneous WX PTE.
int guest_code_fault(uintptr_t addr, unsigned esr) {
    unsigned ec = esr >> 26;
    if ((ec != 0x20 && !(ec == 0x24 && (esr & 64))) || (esr & 63) > 15)
        return 0;
    uintptr_t page = addr & ~4095UL;
    size_t i = vma_find(page);
    if (i == vma_count || page < vmas[i].start || !(vmas[i].flags & VMA_SWITCH) ||
        strcmp(guest_domain(), "u:r:isolated_render:s0"))
        return 0;
    zx_handle_t region = inside(page, 4096) ? arena : low;
    if (ec == 0x20) {
        if (zx_vmar_protect(region, ZX_VM_PERM_READ, page, 4096) ||
            zx_cache_flush((void *)page, 4096, ZX_CACHE_FLUSH_DATA | ZX_CACHE_FLUSH_INSN))
            return 0;
    }
    unsigned access = ec == 0x20 ? ZX_VM_PERM_EXECUTE : ZX_VM_PERM_WRITE;
    if (zx_vmar_protect(region, ZX_VM_PERM_READ | access, page, 4096))
        return 0;
    static unsigned transitions[2];
    if (!transitions[ec == 0x20]++) {
        const char *marker = ec == 0x20 ? "FL_CODE RX\n" : "FL_CODE RW\n";
        zx_debug_write(marker, strlen(marker));
    }
    return 1;
}
static size_t cursor;
static int map_guest(unsigned flags, size_t off, zx_handle_t v, size_t voff, size_t size,
                     uintptr_t *addr) {
    // MAP_FIXED_NOREPLACE is atomic even against mappings not represented
    // in the guest VMA index. No cursor or ASLR fallback on conflict.
    if (flags & ZX_VM_SPECIFIC) {
        zx_handle_t target = low && low_range(*addr, size) ? low : arena;
        return zx_vmar_map(target, flags, off, v, voff, size, addr);
    }
    uintptr_t hint = *addr & ~4095UL;
    if (!(flags & ZX_VM_SPECIFIC_OVERWRITE) && hint && inside(hint, size) &&
        !zx_vmar_map(arena, flags | ZX_VM_SPECIFIC, hint - base, v, voff, size, addr)) {
        if (hint - base == cursor)
            cursor += size;
        return 0;
    }
    if (low && *addr && *addr < low_start && size <= low_end - low_start &&
        !(flags & ZX_VM_SPECIFIC_OVERWRITE))
        *addr = low_start;
    if (low && low_range(*addr, size)) {
        int fixed = flags & ZX_VM_SPECIFIC_OVERWRITE;
        int rc = zx_vmar_map(low, flags | (fixed ? 0 : ZX_VM_SPECIFIC), *addr - low_start, v, voff,
                             size, addr);
        static int logged;
        if (logged++ < 15) {
            char msg[128];
            snprintf(msg, sizeof msg, "FL_LOW address=%lx size=%zx status=%d\n", *addr, size, rc);
            zx_debug_write(msg, strlen(msg));
        }
        if (!rc || fixed)
            return rc;
    }
    if (!(flags & ZX_VM_SPECIFIC_OVERWRITE) &&
        size <= arena_capacity / 2 && cursor <= arena_capacity / 2 - size) {
        int rc = zx_vmar_map(arena, flags | ZX_VM_SPECIFIC, cursor, v, voff, size, addr);
        if (!rc) {
            cursor += size;
            return 0;
        }
    }
    return zx_vmar_map(arena, flags, off, v, voff, size, addr);
}
// The runner gate serializes VM changes. Only private anonymous arena
// mappings own a movable VMO. Never infer ownership from a virtual address.
struct movable {
    zx_handle_t vmo;
    uintptr_t start, end;
    size_t offset;
    unsigned prot;
    struct movable *next;
    unsigned fresh_anon; // Supervisor-created, non-pager, never a received COW handle.
};
static struct movable *private_maps;

// The VMO identity and offset must agree with the live Zircon mapping.
// This also preserves dirty private pages hidden behind PROT_NONE at fork.
// The sorted index is built and released inside snapshot_guest under gate.
static struct movable **snapshot_private_index;
static size_t snapshot_private_index_count;
static int snapshot_private_overlaps;

static int snapshot_private_cmp(const void *a, const void *b) {
    const struct movable *x = *(struct movable * const *)a;
    const struct movable *y = *(struct movable * const *)b;
    return x->start < y->start ? -1 : x->start > y->start ? 1 : 0;
}

void snapshot_private_index_end(void) {
    free(snapshot_private_index);
    snapshot_private_index = NULL;
    snapshot_private_index_count = 0;
    snapshot_private_overlaps = 0;
}

void snapshot_private_index_begin(void) {
    snapshot_private_index_end();
    size_t n = 0;
    for (struct movable *m = private_maps; m; m = m->next)
        ++n;
    if (!n || n > SIZE_MAX / sizeof *snapshot_private_index)
        return;
    struct movable **arr = malloc(n * sizeof *arr);
    if (!arr)
        return;
    size_t i = 0;
    for (struct movable *m = private_maps; m; m = m->next)
        arr[i++] = m;
    qsort(arr, n, sizeof *arr, snapshot_private_cmp);
    for (size_t j = 1; j < n; ++j)
        if (arr[j - 1]->end > arr[j]->start) {
            snapshot_private_overlaps = 1;
            break;
        }
    snapshot_private_index = arr;
    snapshot_private_index_count = n;
}

int snapshot_private_mapping(uint64_t koid, uintptr_t addr, size_t off, size_t size, uint32_t *out) {
    if (snapshot_private_index && !snapshot_private_overlaps) {
        size_t lo = 0, hi = snapshot_private_index_count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (snapshot_private_index[mid]->start <= addr)
                lo = mid + 1;
            else
                hi = mid;
        }
        if (lo) {
            struct movable *m = snapshot_private_index[lo - 1];
            if (addr < m->end && size <= m->end - addr &&
                off == m->offset + (addr - m->start)) {
                zx_info_handle_basic_t info;
                if (zx_object_get_info(m->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
                    return -12;
                if (info.koid == koid)
                    return zx_vmo_create_child(m->vmo, ZX_VMO_CHILD_SNAPSHOT, off, size, out) ? -12 : 1;
            }
        }
        return 0;
    }
    for (struct movable *m = private_maps; m; m = m->next) {
        if (addr < m->start || addr >= m->end || size > m->end - addr ||
            off != m->offset + (addr - m->start))
            continue;
        zx_info_handle_basic_t info;
        if (zx_object_get_info(m->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
            return -12;
        if (info.koid != koid)
            continue;
        return zx_vmo_create_child(m->vmo, ZX_VMO_CHILD_SNAPSHOT, off, size, out) ? -12 : 1;
    }
    return 0;
}

// Take ownership of the received COW handle. Keep the child's provenance
// for nested fork, mremap and MADV_DONTNEED.
static int retain_private(uint32_t handle, uintptr_t addr, size_t size, unsigned prot, unsigned fresh) {
    struct movable *m = malloc(sizeof *m);
    if (!m)
        return -12;
    *m = (struct movable){handle, addr, addr + size, 0, prot, private_maps, fresh};
    private_maps = m;
    return 0;
}

int take_private_mapping(uint32_t handle, uintptr_t addr, size_t size, unsigned prot) {
    int rc = retain_private(handle, addr, size, prot, 0);
    if (rc)
        zx_handle_close(handle);
    return rc;
}

static void drop_private(struct movable **slot) {
    struct movable *m = *slot;
    *slot = m->next;
    zx_handle_close(m->vmo);
    free(m);
}

// Preserve the original VMO offset across a partial unmap or mprotect.
static int split_private(struct movable *m, uintptr_t cut) {
    struct movable *tail = malloc(sizeof *tail);
    zx_handle_t vmo;
    if (!tail || zx_handle_duplicate(m->vmo, ZX_RIGHT_SAME_RIGHTS, &vmo)) {
        free(tail);
        return -12;
    }
    *tail = (struct movable){vmo, cut, m->end, m->offset + cut - m->start, m->prot, m->next, m->fresh_anon};
    m->next = tail;
    m->end = cut;
    return 0;
}

// Update only after Zircon committed a change. When a split cannot be
// recorded, drop the hint rather than preserve stale access to remapped pages.
static void update_private(uintptr_t start, size_t size, int protection) {
    uintptr_t end = start + size;
    struct movable **slot = &private_maps;
    while (*slot) {
        struct movable *m = *slot;
        if (start >= m->end || end <= m->start || protection == (int)m->prot) {
            slot = &m->next;
            continue;
        }
        if (start > m->start) {
            if (split_private(m, start)) {
                drop_private(slot);
                continue;
            }
            slot = &m->next;
            continue;
        }
        if (end < m->end && split_private(m, end)) {
            drop_private(slot);
            continue;
        }
        if (protection < 0)
            drop_private(slot);
        else {
            m->prot = (unsigned)protection;
            slot = &m->next;
        }
    }
}

#include "rom-image.h"
static int rom_readonly_data(const struct file *file, unsigned prot) {
    return file && prot == ZX_VM_PERM_READ && guest_rom_file(file) &&
           !rom_loader_image(file->data, file->size);
}

// A read-only package or other ROM file may span many extents. Reserve once, keep holes
// anonymous and never expose bytes past EOF from the last disk page.
static long map_package(const struct file *file, size_t off, size_t size) {
    if (off >= file->size || !file->data)
        return -1;
    size_t bytes = file->size - off;
    if (bytes > size)
        bytes = size;
    size_t full = bytes & ~4095UL;
    if (!full)
        return -1;
    zx_handle_t zero;
    if (zx_vmo_create(size, 0, &zero))
        return -1;
    uintptr_t addr = 0;
    int rc = bytes > full ? zx_vmo_write(zero, file->data + off + full, full, bytes - full) : 0;
    if (!rc)
        rc = map_guest(ZX_VM_PERM_READ, 0, zero, 0, size, &addr);
    zx_handle_close(zero);
    if (rc)
        return -1;
    if (volume_pages(file, off, full, arena, addr - base)) {
        zx_vmar_unmap(arena, addr, size);
        return -1;
    }
    static unsigned maps;
    static size_t shared;
    shared += full;
    if (++maps == 1 || !(maps % 32)) {
        unsigned pid, uid, gid;
        char msg[112];
        guest_ids(&pid, &uid, &gid);
        snprintf(msg, sizeof msg, "FL_PACKAGE_MAP pid=%u maps=%u lazy_bytes=%zu\n", pid, maps, shared);
        zx_debug_write(msg, strlen(msg));
    }
    return addr;
}
// The first half of the guest arena is used by the mmap cursor. The
// program break grows upwards in the same VMAR, so the regular fork
// snapshot already contains its pages. Never replace an existing mapping.
static size_t heap_bytes;
size_t guest_heap_bytes(void) { return heap_bytes; }
static void ro_seal_unmap(uintptr_t start, size_t size);
static long change_break(uintptr_t requested) {
    uintptr_t start = base + arena_capacity / 2;
    uintptr_t current = start + heap_bytes;
    if (requested < start || requested > base + arena_capacity)
        return current;
    size_t next = requested - start;
    size_t end = (next + 4095) & ~4095UL;
    size_t old = (heap_bytes + 4095) & ~4095UL;
    if (end != old && vma_reserve(vma_count + 3))
        return current;
    if (end > old) {
        zx_handle_t pages;
        if (zx_vmo_create(end - old, 0, &pages))
            return current;
        uintptr_t address;
        int rc = zx_vmar_map(arena, ZX_VM_SPECIFIC | ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                             arena_capacity / 2 + old, pages, 0, end - old, &address);
        if (rc || retain_private(pages, address, end - old,
                                 ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 1)) {
            if (!rc)
                zx_vmar_unmap(arena, address, end - old);
            zx_handle_close(pages);
            return current;
        }
        vma_record(start + old, end - old, 0, old, NULL);
    } else if (end < old) {
        if (zx_vmar_unmap(arena, start + end, old - end))
            return current;
        vma_forget(start + end, start + old);
        update_private(start + end, old - end, -1);
        ro_seal_unmap(start + end, old - end);
    }
    heap_bytes = next;
    return requested;
}

#include "ro-seal.inc"
#include "discard.inc"
#include "mremap.inc"
// Under the guest VM gate. The supervisor also owns mappings in this
// process, so validate the VMAR before consulting the process map.
static int mapped_interval(uintptr_t addr, size_t len) {
    if (!inside(addr, len) && !(low && low_range(addr, len)))
        return -12;
    // Like Starnix MemoryManager, walk only the VMAs intersecting this
    // advice/sync range. The guest gate protects the ordered VMA index.
    // Fall back for loader and special mappings outside the normal index.
    uintptr_t end = addr + len;
    uintptr_t next = addr;
    for (size_t i = vma_find(addr); i < vma_count && vmas[i].start <= next; ++i) {
        next = vmas[i].end;
        if (next >= end)
            return 0;
    }
    struct snapshot_storage view __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count;
    if (snapshot_region(&view, &count, inside(addr, len) ? arena : low))
        return -12;
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &view.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || addr - m->base >= m->size)
            continue;
        addr = m->base + m->size;
        if (addr >= end)
            return 0;
    }
    return -12;
}

// Huawei 6.6 mm/msync.c. Writable shared workspace mappings directly
// reference the file VMO. There is no second cache or durable block store
// to flush, and private COW pages must never be copied back to the file.
static long sync_mapping(uintptr_t addr, size_t len, unsigned flags) {
    addr &= 0x00ffffffffffffffUL;
    if ((flags & ~7u) || (flags & 5) == 5 || (addr & 4095))
        return -22;
    len = (len + 4095) & ~4095UL;
    return len ? mapped_interval(addr, len) : 0;
}

#include "jit-publish.inc"
#include "jit-memory.inc"

enum { FL_FIXED_NOREPLACE = 0x100000 };
static long map_error(int status, unsigned flags) {
    if ((flags & ZX_VM_SPECIFIC) && status == ZX_ERR_ALREADY_EXISTS)
        return -17;
    return status == ZX_ERR_ACCESS_DENIED ? -13 : -12;
}

static long vm_impl(long nr, uint64_t *x, unsigned *private_copy, struct vma_label **shared_view,
                    zx_handle_t *binder_vmo) {
    if (!arena && !low && !strcmp(exe_path, "/system/bin/appspawn"))
        reserve_low();
    if (!arena && zx_vmar_allocate(zx_vmar_root_self(),
                                   ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE |
                                       ZX_VM_CAN_MAP_EXECUTE | ZX_VM_CAN_MAP_SPECIFIC,
                                   0, arena_capacity, &arena, &base))
        return -12;
    uintptr_t addr = x[0];
    if (nr == FL_brk)
        return change_break(addr);
    if (nr == FL_msync)
        return sync_mapping(addr, x[1], x[2]);
    if (nr == FL_madvise) {
        unsigned advice = x[2];
        addr &= 0x00ffffffffffffffUL;
        if ((addr & 4095) || x[1] > UINTPTR_MAX - 4095)
            return -22;
        size_t len = (x[1] + 4095) & ~4095UL;
        if (addr > UINTPTR_MAX - len)
            return -22;
        if (advice == 4 || advice == 8 || advice == 24) {
            static unsigned rom_samples;
            zx_time_t begin = rom_samples < 16 ? zx_clock_get_monotonic() : 0;
            long result = len ? discard_pages(addr, len, advice) : 0;
            // The supervisor's slow-call log omits successful short
            // restores. Bound these samples and exclude file names and VAs.
            if (begin && (discard_paths & DISCARD_ROM)) {
                zx_time_t elapsed = zx_clock_get_monotonic() - begin;
                ++rom_samples;
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                char msg[128];
                snprintf(msg, sizeof msg, "FL_ROM_RESTORE pid=%u bytes=%zu paths=%x us=%ld rc=%ld\n",
                         pid, len, discard_paths, (long)(elapsed / 1000), result);
                zx_debug_write(msg, strlen(msg));
            }
            return result;
        }
        if (advice > 3 && advice != 20)
            return -38;
        int rc = len ? mapped_interval(addr, len) : 0;
        // NORMAL, RANDOM and SEQUENTIAL are readahead hints. The
        // workspace has no disk readahead. WILLNEED and COLD have VMAR
        // operations which leave the contents of the mapping intact.
        if (rc || !len || advice < 3)
            return rc;
        zx_handle_t region = inside(addr, len) ? arena : low;
        unsigned op = advice == 3 ? ZX_VMAR_OP_PREFETCH : ZX_VMAR_OP_DONT_NEED;
        return zx_vmar_op_range(region, op, addr, len, NULL, 0) ? -95 : 0;
    }
    if (nr == FL_mremap) {
        discard_revoke(x[0], x[1]);
        if (x[3] & 2)
            discard_revoke(x[4], x[2]);
        return move_mapping(x);
    }
    if (!x[1] || x[1] > arena_capacity)
        return -22;
    size_t size = (x[1] + 4095) & ~4095UL;
    unsigned prot = x[2] & 7;
    zx_handle_t region = low && low_range(addr, size) ? low : inside(addr, size) ? arena : 0;
    if (nr == FL_munmap)
        return region && !zx_vmar_unmap(region, addr, size) ? 0 : -22;
    if (nr == FL_mprotect) {
        if (!region || ((prot & 4) && vma_rom_nx(addr, size)))
            return -13;
        int switching = (prot & 6) == 6;
        if (switching && (prot != 7 || !code_range(addr, size) || !renderer_code_allowed()))
            return -13;
        if (vma_reserve(vma_count + 2))
            return -12;
        if (prot & ZX_VM_PERM_EXECUTE)
            discard_revoke(addr, size);
        if (zx_vmar_protect(region, switching ? 3u : prot, addr, size))
            return -13;
        code_protection(addr, size, switching);
        return 0;
    }
    if (nr != FL_mmap)
        return -38;
    int jitfort = jitfort_anonymous(x[3]);
    if (jitfort) {
        int rc = jitfort_prepare_map(x[3], prot, x[5]);
        if (rc)
            return rc;
        if (prot & ZX_VM_PERM_EXECUTE)
            return guest_jitfort_reserve(size);
    }
    if ((prot & 6) == 6)
        return -13;
    size_t off = 0;
    unsigned flags = prot;
    if (x[3] & (16 | FL_FIXED_NOREPLACE)) {
        if (!region)
            return -22;
        flags |= x[3] & FL_FIXED_NOREPLACE ? ZX_VM_SPECIFIC : ZX_VM_SPECIFIC_OVERWRITE;
        off = addr - (region == low ? low_start : base);
    }
    const struct file *file = NULL;
    if (!(x[3] & 32)) {
        file = by_fd(x[4]);
        if (!file || guest_path_fd(x[4]))
            return -9;
        if (x[5] & 4095)
            return -22;
        if ((prot & 4) && file->path && (storage_flags(file->path) & 8))
            return -1;
    } else if (prot & 4)
        return -13;
    if (file && file->path && !strcmp(file->path, "/dev/binder")) {
        // binder_mmap excludes VM_WRITE and clears VM_MAYWRITE. Use a
        // read-only mapping handle, retaining the writable VMO for delivery.
        if (prot & ZX_VM_PERM_WRITE)
            return -1;
        zx_handle_t v, ro;
        if (zx_vmo_create(size, 0, &v))
            return -12;
        int rc = zx_handle_duplicate(v, ZX_RIGHT_READ | ZX_RIGHT_MAP, &ro);
        if (!rc) {
            rc = map_guest(flags, off, ro, 0, size, &addr);
            zx_handle_close(ro);
        }
        if (rc) {
            zx_handle_close(v);
            return map_error(rc, flags);
        }
        *binder_vmo = v;
        return addr;
    }
    if (file && file->path && !strcmp(file->path, "/sys/fs/selinux/status")) {
        if (x[5] || size != 4096 || file->size != 5 * sizeof(uint32_t))
            return -EINVAL;
        if (prot & (ZX_VM_PERM_WRITE | ZX_VM_PERM_EXECUTE))
            return -EACCES;
        zx_handle_t page;
        if (zx_vmo_create(4096, 0, &page))
            return -ENOMEM;
        if (zx_vmo_write(page, file->data, 0, file->size)) {
            zx_handle_close(page);
            return -EIO;
        }
        if (zx_handle_replace(page, ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_INSPECT |
                              ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | ZX_RIGHT_GET_PROPERTY, &page))
            return -EACCES;
        struct vma_label *label = retain_shared_vmo(page);
        int rc = label ? map_guest(flags, off, page, 0, size, &addr) : ZX_ERR_NO_MEMORY;
        zx_handle_close(page);
        if (rc) {
            vma_put(label);
            return map_error(rc, flags);
        }
        *shared_view = label;
        return (long)addr;
    }
    int memfd = file && guest_memfd(x[4]);
    int shared_device = 0;
#ifdef FL_NVE
    shared_device = guest_oem_node(file);
#endif
    if (memfd || shared_device) {
        unsigned type = x[3] & 3;
        zx_handle_t view;
        int rc;
#ifdef FL_NVE
        if (shared_device)
            rc = guest_oem_map(x[4], prot, type, x[5], size, &view);
        else
#endif
            rc = memfd_map_begin(x[4], prot, type, x[5], size, &view);
        if (rc)
            return rc;
        // Keep the exact view rights for fork, including after close(fd).
        // The VMA label owns it through splits, replacement and unmap.
        struct vma_label *label = NULL;
        if (type != 2) {
            zx_info_handle_basic_t info;
            if (!zx_object_get_info(view, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
                label = vma_text("");
            if (!label) {
                zx_handle_close(view);
                if (memfd)
                    memfd_map_end(x[4]);
                return -12;
            }
            label->parameter = info.koid;
            label->inherited = view;
            flags |= ZX_VM_ALLOW_FAULTS;
        }
        rc = map_guest(flags, off, view, type == 2 ? 0 : x[5], size, &addr);
        if (memfd)
            memfd_map_end(x[4]);
        if (!rc && !strcmp(file->path, "/memfd:relro_cache (deleted)")) {
            static unsigned seen;
            unsigned bit = 1u << type;
            if (!(seen & bit)) {
                seen |= bit;
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                char line[96];
                snprintf(line, sizeof line, "FL_RELRO_MAP pid=%u type=%u prot=%u\n", pid, type, prot);
                zx_debug_write(line, strlen(line));
            }
        }
        if (!label)
            zx_handle_close(view);
        else if (rc)
            vma_put(label);
        else
            *shared_view = label;
        return rc ? map_error(rc, flags) : (long)addr;
    }
    if (file && fb_descriptor(x[4])) {
        if (fb_descriptor(x[4]) < 0 || (prot & 4))
            return -13;
        if ((x[3] & 3) != 1 || !fb_range(x[5], size))
            return -22;
        struct vma_label *shared = retain_shared_vmo(guest_fb);
        int rc = map_guest(flags, off, guest_fb, x[5], size, &addr);
        if (rc) {
            vma_put(shared);
            return map_error(rc, flags);
        }
        *shared_view = shared;
        fb_direct_claim();
        return addr;
    }
#ifdef FL_CORE_IMAGES
    if (file && cmdlist_descriptor(x[4])) {
        zx_handle_t pool = cmdlist_pool_vmo(x[4]);
        int mrc = 0;
        if (cmdlist_descriptor(x[4]) < 0 || (prot & 4))
            mrc = -13;
        else if (!pool || (x[3] & 3) != 1 || x[5] != 0 || size > FL_CMDLIST_POOL_SIZE)
            mrc = -22;
        long mret = mrc;
        struct vma_label *shared = NULL;
        if (!mrc) {
            shared = retain_shared_vmo(pool);
            mrc = map_guest(flags, off, pool, 0, size, &addr);
            if (mrc) {
                vma_put(shared);
                mret = map_error(mrc, flags);
            } else {
                *shared_view = shared;
                mret = (long)addr;
            }
        }
        static unsigned cmdlist_map_n;
        if (++cmdlist_map_n <= 32) {
            unsigned cpid, cu, cg;
            guest_ids(&cpid, &cu, &cg);
            char cline[128];
            snprintf(cline, sizeof cline, "FL_CMDLIST_MAP pid=%u size=%lu prot=%lu rc=%ld\n",
                     cpid, (unsigned long)size, (unsigned long)prot, mret);
            zx_debug_write(cline, strlen(cline));
        }
        return mret;
    }
#endif
    if (file && (dma_by_fd(x[4]) || ashmem_by_fd(x[4]))) {
        if ((x[3] & 3) != 1)
            return -95;
        zx_handle_t view;
        struct fl_dma *dma = dma_by_fd(x[4]);
        int rc = dma ? fl_dma_view(dma, prot, x[5], size, &view)
                     : ashmem_view(ashmem_by_fd(x[4]), prot, x[5], size, &view);
        if (rc)
            return rc;
        struct vma_label *shared = retain_shared_vmo(view);
        if (!shared) {
            zx_handle_close(view);
            return -12;
        }
        rc = map_guest(flags, off, view, x[5], size, &addr);
        zx_handle_close(view);
        if (rc) {
            vma_put(shared);
        } else {
            *shared_view = shared;
        }
        static int observed;
        if (!rc && !dma && !observed && !strcmp(guest_domain(), "u:r:render_service:s0")) {
            static const char msg[] = "FL_ASHMEM renderer mapped shared VMO\n";
            zx_debug_write(msg, sizeof msg - 1);
            observed = 1;
        }
        return rc ? map_error(rc, flags) : (long)addr;
    }
    if (file && backing(file)) {
        if (ws_shared_mmap_prepare) {
            int prc = ws_shared_mmap_prepare(file, x[3] & 3, x[5], size);
            if (prc)
                return prc;
        }
        if (prot & 4)
            return -13;
        uint64_t vmo_size = 0;
        int have_vmo_size = !zx_vmo_get_size(backing(file), &vmo_size);
        if (have_vmo_size && fl_workspace_vmo_size_sync)
            fl_workspace_vmo_size_sync(file, vmo_size);
        uint64_t limit = have_vmo_size ? vmo_size : (uint64_t)file->size;
        if ((x[3] & 3) != 2)
            flags |= ZX_VM_ALLOW_FAULTS;
        else if (x[5] >= limit)
            return -22;
        zx_handle_t view = 0;
        long rc = storage_view(x[4], prot, x[3] & 3, x[5], size, &view);
        if (rc < 0)
            return rc;
        zx_handle_t mapped_vmo = view ? view : backing(file);
        struct vma_label *shared = (x[3] & 3) != 2 ? retain_shared_vmo(mapped_vmo) : NULL;
        if (shared && file->path && strstr(file->path, "-shm")) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[192];
            snprintf(line, sizeof line, "FL_WS_MAP pid=%u fd=%lu koid=%lu off=%lu len=%zu eof=%lu cap=%lu\n",
                     pid, (unsigned long)x[4], (unsigned long)shared->parameter, (unsigned long)x[5],
                     size, (unsigned long)file->size, (unsigned long)limit);
            zx_debug_write(line, strlen(line));
        }
        int status = map_guest(flags, off, mapped_vmo, rc == 1 ? 0 : x[5], size, &addr);
        if (view)
            zx_handle_close(view);
        if (status) {
            vma_put(shared);
        } else {
            *shared_view = shared;
        }
        return status ? map_error(status, flags) : (long)addr;
    }
    // Starnix create_anonymous_mapping_vmo upgrades the VMO via VMEX.
    // Omit that upgrade for JITFORT. The initial VMO lacks EXECUTE, so
    // Zircon also rejects later RX mprotect, including on a moved mapping.
    // Ordinary private COW snapshots preserve that restriction at fork.
    int ark = !jitfort && (x[3] & 2) && (!strcmp(exe_path, "/system/bin/appspawn") ||
              (!file && (x[3] & 3) == 2 && renderer_code_allowed()));
    // Read-only ROM data never needs VMEX, even in appspawn descendants.
    // Preserve this ceiling for the anonymous EOF tail and fork copies too.
    int rom_data = rom_readonly_data(file, prot);
    if (rom_data)
        ark = 0;
    if (file && !(prot & 2) && prot) {
        zx_handle_t slice = volume_slice(file, x[5], size);
        if (slice) {
            int usable = (!(prot & 4) && !ark) ||
                         !zx_vmo_replace_as_executable(slice, ZX_HANDLE_INVALID, &slice);
            if (usable) {
                int rc = map_guest(flags, off, slice, 0, size, &addr);
                zx_handle_close(slice);
                if (!rc)
                    return addr;
            } // replace_as_executable consumes the input even on failure.
        }
    }
    if (file && !ark && !addr && flags == ZX_VM_PERM_READ && size >= 8192) {
        size_t n = strlen(file->path);
        if ((rom_data && (x[3] & 3) == 2) ||
            (n > 4 && (!strcmp(file->path + n - 4, ".hap") || !strcmp(file->path + n - 4, ".hsp")))) {
            long mapped = map_package(file, x[5], size);
            if (mapped >= 0)
                return mapped;
        }
    }
    int shared_anon = !file && (x[3] & 3) == 1;
    int trace_copy = ark && file && !(prot & ZX_VM_PERM_WRITE) && prot &&
                     file->size > x[5] && guest_rom_file(file);
    zx_time_t begin = trace_copy ? zx_clock_get_monotonic() : 0;
    zx_handle_t v = 0;
    if (file && (x[3] & 3) == 2 && fl_haplib_snapshot)
        v = fl_haplib_snapshot(file, x[5], size);
#ifdef FL_EXPERIMENTAL_ROM_COW
    // r69: broad pager cloning severely regressed loader progress. Keep
    // eager copying until fault latency is bounded in a controlled run.
    if (!v && file && (x[3] & 3) == 2)
        v = volume_private(file, x[5], size);
#endif
    int cow = !!v;
    if (cow)
        flags |= ZX_VM_ALLOW_FAULTS; // pager-backed private child
    if (!cow && zx_vmo_create(size, shared_anon ? ZX_VMO_RESIZABLE : 0, &v))
        return -12;
    zx_time_t copy_start = trace_copy ? zx_clock_get_monotonic() : 0;
    zx_time_t warm_time = 0;
    size_t n = 0;
    if (!cow && file && file->size > x[5]) {
        n = file->size - x[5];
        if (n > size)
            n = size;
        // Warm every chunk immediately before copying it. A single hint
        // for the first 256 KiB leaves a large ELF's remaining pages to
        // fault one at a time inside zx_vmo_write.
        size_t chunk = guest_rom_file(file) && guest_rom_image() == 2 ? 256u << 10 : n;
        for (size_t copied = 0; copied < n; ) {
            size_t amount = n - copied < chunk ? n - copied : chunk;
            zx_time_t t = trace_copy ? zx_clock_get_monotonic() : 0;
            rom_copy_prefetch(file, x[5] + copied, amount);
            if (trace_copy)
                warm_time += zx_clock_get_monotonic() - t;
            if (zx_vmo_write(v, file->data + x[5] + copied, copied, amount)) {
                zx_handle_close(v);
                return -5;
            }
            copied += amount;
        }
    }
    // Ark publishes code through private mappings that transition to RX.
    // Keep the executable VMO handle in the supervisor and reject WX mappings.
    zx_time_t copy_end = trace_copy && !cow ? zx_clock_get_monotonic() : copy_start;
    if (((prot & 4) || ark) && zx_vmo_replace_as_executable(v, ZX_HANDLE_INVALID, &v))
        return -13;
    if (trace_copy) {
        static size_t bytes, cow_bytes;
        static zx_time_t prep_ns, warm_ns, write_ns, vmex_ns;
        static unsigned count, slow, clones;
        zx_time_t done = zx_clock_get_monotonic();
        bytes += n;
        clones += cow;
        cow_bytes += cow ? size : 0;
        prep_ns += copy_start - begin;
        warm_ns += warm_time;
        write_ns += copy_end - copy_start - warm_time;
        vmex_ns += done - copy_end;
        ++count;
        if (!(count & (count - 1)) || !(count % 512) || (done - begin >= 20000000 && ++slow <= 8)) {
            unsigned pid, uid, gid;
            char line[320];
            guest_ids(&pid, &uid, &gid);
            snprintf(line, sizeof line, "FL_SPAWN_ROM pid=%u maps=%u bytes=%zu copy_us=%ld "
                     "vmex_us=%ld last_us=%ld cow=%u cow_bytes=%zu prep_us=%ld "
                     "prefetch_us=%ld write_us=%ld last_cow=%d last_size=%zu\n",
                     pid, count, bytes, (long)((warm_ns + write_ns) / 1000),
                     (long)(vmex_ns / 1000), (long)((done - begin) / 1000), clones, cow_bytes,
                     (long)(prep_ns / 1000), (long)(warm_ns / 1000), (long)(write_ns / 1000),
                     cow, size);
            zx_debug_write(line, strlen(line));
        }
    }
    struct movable *mapping = NULL;
    if (!file && (x[3] & 3) == 2) {
        mapping = malloc(sizeof *mapping);
        if (!mapping) {
            zx_handle_close(v);
            return -12;
        }
    }
    if (shared_anon) {
        zx_info_handle_basic_t info;
        if (zx_object_get_info(v, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
            !(*shared_view = vma_text(""))) {
            zx_handle_close(v);
            return -12;
        }
        (*shared_view)->parameter = info.koid;
        (*shared_view)->inherited = v;
        flags |= ZX_VM_ALLOW_FAULTS;
    }
    int status = map_guest(flags, off, v, 0, size, &addr);
    if (shared_anon) {
        if (status) {
            vma_put(*shared_view);
            *shared_view = NULL;
            return map_error(status, flags);
        }
        return addr;
    }
    if (!status && file && (x[3] & 3) == 2 && file->mode >> 12 == 8 && inside(addr, size)) {
        *private_copy = 1;
        remember_file_copy(v, addr, size, file, x[5], !cow && !(prot & ZX_VM_PERM_EXECUTE)); // consumes v
        return addr;
    }
    if (!status && mapping && (inside(addr, size) || (low && low_range(addr, size)))) {
        if (flags & ZX_VM_SPECIFIC_OVERWRITE)
            update_private(addr, size, -1);
        *mapping = (struct movable){v, addr, addr + size, 0, prot, private_maps, 1};
        private_maps = mapping;
    } else {
        free(mapping);
        zx_handle_close(v);
    }
    return status ? map_error(status, flags) : (long)addr;
}
// Set only around the current guest dispatch while holding the VM gate.
struct vm_caller { unsigned tid; uintptr_t pc, lr; };
static struct vm_caller vm_caller;
void guest_vm_caller(unsigned tid, uintptr_t pc, uintptr_t lr) {
    vm_caller = (struct vm_caller){tid, pc, lr};
}
struct vm_op_entry {
    struct vm_caller caller;
    uint64_t a, b, c, d, off, rc;
    long nr;
    _Atomic unsigned seq;
};
static struct vm_op_entry vm_ops_ring[128];
static _Atomic unsigned vm_ops_pos;

// Preserve only executable mapping provenance for fault diagnostics.
static struct module {
    uintptr_t addr, size, offset;
    const char *path;
} modules[2048];
static size_t module_count;
#include "param-ws-guard.inc"
static void trie_diag(unsigned, uintptr_t, uintptr_t, uintptr_t, const struct snapshot_storage *, size_t);
static void trie_diag_reset(void);
// Kinfo is a live kernel publication mapping. A stale pointer after
// MAP_FIXED, mremap, sealing or heap shrink would target unrelated data.
static int block_overlap(uintptr_t address, size_t len) {
    return block_page && len && address < block_page + 4096 &&
           (address >= block_page || len > block_page - address);
}
// Report only failed or unusual remaps. Loader page replacements are
// frequent enough to dominate a serial trace. Do not log virtual addresses.
static void trace_remap(const uint64_t *x, unsigned kind, int tagged, long rc) {
    if (rc >= 0 && x[3] == (MR_FIXED | MR_MAYMOVE) && x[1] == x[2] && !kind && !tagged)
        return;
    static unsigned samples[2];
    unsigned n = ++samples[rc < 0];
    if (n > 2 && (n & (n - 1)))
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[176];
    snprintf(line, sizeof line, "FL_MREMAP pid=%u kind=%u flags=%lx old=%lu new=%lu "
             "moved=%u rc=%ld n=%u tagged=%d\n", pid, kind, x[3], x[1], x[2],
             (unsigned)(rc >= 0 && (uintptr_t)rc != x[0]), rc < 0 ? rc : 0L, n, tagged);
    zx_debug_write(line, strlen(line));
}
unsigned guest_discard_paths(void) {
    return discard_paths;
}

long vm_call(long nr, uint64_t *x) {
    if (nr == FL_madvise)
        discard_paths = 0;
    // Huawei arch/liblinux/mm/mmap.c and Linux 6.6 mm/mmap.c use all
    // four MAP_TYPE bits. Do not turn unsupported feature probes into
    // ordinary writable anonymous memory. Validate before any replacement.
    uint64_t mapping[6];
    if (nr == FL_mmap) {
        unsigned flags = x[3], type = flags & 15;
        if (type < 1 || type > 3 || (type == 3 && (flags & 32)) ||
            (x[5] & 4095) || ((flags & 0x100) && (!(flags & 32) || type != 2)))
            return -22;
        if (type == 3) {
            // No DAX/MAP_SYNC provider. Reject unknown flags for
            // MAP_SHARED_VALIDATE, then use the normal shared path.
            const unsigned valid = 3 | 16 | 0x800 | 0x1000 | 0x2000 | 0x4000 |
                                   0x8000 | 0x10000 | 0x20000 | FL_FIXED_NOREPLACE;
            if (flags & ~valid)
                return -95;
            memcpy(mapping, x, sizeof mapping);
            mapping[3] = flags & ~2u;
            x = mapping;
        }
        if (flags & FL_FIXED_NOREPLACE) {
            if (x[0] & 4095)
                return -22;
            if (jitfort_anonymous(flags) && (x[2] & 4))
                return -95;
        }
    }
    // Linux v6.6 mm/mremap.c strips only the source tag. Do this before
    // checking protected ranges, and keep tagged FIXED destinations invalid.
    uint64_t remap[5];
    unsigned kind = 0;
    int tagged = 0;
    if (nr == FL_mremap) {
        memcpy(remap, x, sizeof remap);
        tagged = !!(remap[0] >> 56);
        remap[0] &= 0x00ffffffffffffffUL;
        x = remap;
        // musl pthread_getattr_np (0x1e9174) walks down the main stack.
        // Every mapped page is followed by another stack page or the
        // boundary of the dedicated VMAR. Expansion in place cannot fit.
        // At the guard page normal validation instead reports EFAULT.
        size_t left = guest_stack_left(x[0]);
        if (left && !x[3] && !(x[0] & 4095) && x[1] && x[1] <= left &&
            x[2] >= x[1] && x[2] <= arena_capacity)
            return ((x[1] - 1) >> 12) == ((x[2] - 1) >> 12) ? (long)x[0] : -12;
        size_t i = vma_find(x[0]);
        if (i < vma_count && x[0] >= vmas[i].start)
            kind = vmas[i].flags;
        else if (!x[0])
            kind = 5;
        else if (inside(x[0], 4096) || (low && low_range(x[0], 4096)))
            kind = 4;
        else {
            kind = 6;
            for (unsigned j = 0; j < 3; ++j) {
                zx_info_vmar_t info;
                zx_handle_t region = guest_code_region(j);
                if (region && !zx_object_get_info(region, ZX_INFO_VMAR, &info, sizeof info, NULL, NULL) &&
                    x[0] >= info.base && x[0] - info.base < info.len) {
                    kind = 7 + j;
                    break;
                }
            }
        }
    }
    if (block_page) {
        if ((nr == FL_mprotect || nr == FL_munmap || nr == FL_mremap ||
             (nr == FL_mmap && (x[3] & 16))) && block_overlap(x[0], x[1]))
            return -1;
        if (nr == FL_mremap && (x[3] & 2) && block_overlap(x[4], x[2]))
            return -1;
        if (nr == FL_madvise && block_overlap(x[0] & 0x00ffffffffffffffUL, x[1]) &&
            ((unsigned)x[2] == 4 || (unsigned)x[2] == 8 || (unsigned)x[2] == 24))
            return -1;
    }
    long denied = ro_seal_guard(nr, x);
    if (denied)
        return denied;
    if ((nr == FL_mmap || nr == FL_mremap || nr == FL_munmap) && vma_reserve(vma_count + 4))
        return -12;
    last_private_read = (struct ro_span){0};
    if (jit_guard(nr, x, &denied))
        return denied;
    unsigned private_copy = 0;
    struct vma_label *shared_view = NULL;
    zx_handle_t binder_vmo = 0;
    long rc = vm_impl(nr, x, &private_copy, &shared_view, &binder_vmo);
    if (nr == FL_mremap)
        trace_remap(x, kind, tagged, rc);
    if (nr == FL_mprotect && !rc && x[2] == ZX_VM_PERM_READ) {
        size_t i = vma_find(x[0]);
        if (i < vma_count && vmas[i].private_copy && x[0] >= vmas[i].start &&
            x[1] <= vmas[i].end - x[0])
            last_private_read = (struct ro_span){.start = x[0], .end = x[0] + x[1]};
    }
    if (nr == FL_mmap && rc >= 0 && jitfort_anonymous(x[3]) && (x[2] & 4))
        return rc; // The dedicated child VMAR already recorded this range.
    if (nr == FL_mmap && rc >= 0) {
        unsigned flags = (x[3] & 1) ? VMA_SHARED : 0;
        if ((x[3] & 0x23) == 0x22 && !jitfort_anonymous(x[3]) && renderer_code_allowed())
            flags |= VMA_CODE;
        if (!(x[3] & 32))
            flags |= VMA_FILE;
        if ((flags & VMA_FILE) && rom_readonly_data(by_fd(x[4]), x[2] & 7))
            flags |= VMA_ROM_NX;
        struct vma_region *mapped = vma_record(rc, (x[1] + 4095) & ~4095UL, flags,
                                               flags & VMA_FILE ? x[5] : 0,
                                               flags & VMA_FILE ? by_fd(x[4]) : NULL);
        // vma_record first revokes any displaced receive arena. Publish
        // only now, so a fixed replacement cannot invalidate itself.
        if (binder_vmo)
            binder_install(binder_vmo, rc, mapped->end - mapped->start);
        mapped->shared_view = shared_view;
        mapped->private_copy = private_copy;
        if (!private_copy && (x[3] & 16))
            ro_seal_unmap(rc, (x[1] + 4095) & ~4095UL);
    }
    if (nr == FL_mremap && rc >= 0 && (x[3] & 2))
        ro_seal_unmap(rc, (x[2] + 4095) & ~4095UL);
    if (nr == FL_munmap && !rc) {
        size_t len = (x[1] + 4095) & ~4095UL;
        vma_forget(x[0], x[0] + len);
        ro_seal_unmap(x[0], len);
    }
    // Private anonymous MAP_FIXED dropped displaced entries in vm_impl before
    // recording its new movable node. Fast paths add no node and still need it.
    if (nr == FL_mmap && rc >= 0 && (x[3] & 16) &&
        !((x[3] & 32) && (x[3] & 3) == 2))
        update_private(rc, (x[1] + 4095) & ~4095UL, -1);
    if (nr == FL_mmap && !(x[3] & 32)) {
        const struct file *file = by_fd(x[4]);
        if (file && file->path)
            bms_io_sample(file->path, nr, rc);
        if (fl_haplib_map_result && ((x[2] & 4) || rc < 0))
            fl_haplib_map_result(file, (unsigned)x[2], rc);
        if (file && file->path && !strncmp(file->path, "/system/app/SceneBoard/", 23)) {
            static unsigned counts[2];
            unsigned n = ++counts[rc < 0];
            if (!(n & (n - 1))) {
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                char msg[96];
                snprintf(msg, sizeof msg, "FL_SCENE_IO pid=%u nr=%ld error=%ld samples=%u\n",
                         pid, nr, rc < 0 ? rc : 0, n);
                zx_debug_write(msg, strlen(msg));
            }
        }
    }
    if (!rc && (nr == FL_mprotect || nr == FL_munmap))
        update_private(x[0], (x[1] + 4095) & ~4095UL, nr == FL_mprotect ? ((x[2] & 7) == 7 ? 3 : (int)(x[2] & 7)) : -1);
    if (nr == FL_mmap && rc < 0) {
        static unsigned mmap_fail_samples[16];
        unsigned idx = rc == -22 ? 0 : rc == -12 ? 1 : rc == -1 ? 2 : 3;
        unsigned n = ++mmap_fail_samples[idx];
        if (n <= 8 || !(n & (n - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[192];
            int w = snprintf(line, sizeof line,
                             "FL_MMAP_FAIL pid=%u rc=%ld addr=%lx len=%lx prot=%lx flags=%lx fd=%ld off=%lx n=%u\n",
                             pid, rc, (unsigned long)x[0], (unsigned long)x[1], (unsigned long)x[2],
                             (unsigned long)x[3], (long)x[4], (unsigned long)x[5], n);
            if (w > 0)
                zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
        }
    }
    if (nr == FL_mmap && rc >= 0 && ((x[2] & 4) || x[5] == 0) && !(x[3] & 32) && !guest_memfd(x[4])) {
        const struct file *f = by_fd(x[4]);
        if (f)
            param_ws_track(f->path, rc, x[5]);
        if (f && module_count < 2048)
            modules[module_count++] = (struct module){rc, x[1], x[5], f->path};
    }
    if (rc >= 0 && (nr == FL_mmap || nr == FL_mprotect))
        param_ws_guard_check();
    if (nr == FL_mmap || nr == FL_munmap || nr == FL_mprotect || nr == FL_mremap || nr == FL_madvise ||
        nr == FL_brk) {
        unsigned seq = atomic_fetch_add_explicit(&vm_ops_pos, 1, memory_order_relaxed) + 1;
        struct vm_op_entry *e = &vm_ops_ring[(seq - 1) & 127];
        atomic_store_explicit(&e->seq, 0, memory_order_relaxed);
        e->caller = vm_caller;
        e->nr = nr;
        e->a = x[0];
        e->b = nr == FL_brk ? 0 : x[1];
        e->c = nr == FL_brk || nr == FL_munmap ? 0 : x[2];
        e->d = nr == FL_mmap || nr == FL_mremap ? x[3] : 0;
        e->off = nr == FL_mmap ? x[5] : nr == FL_mremap && (x[3] & 2) ? x[4] : 0;
        e->rc = (uint64_t)rc;
        atomic_store_explicit(&e->seq, seq, memory_order_release);
        if (!(seq & 255))
            trie_diag(seq, guest_interpreter_base(), 0, 0, NULL, 0);
    }
    return rc;
}
int guest_stack_address(uintptr_t sp) {
    return arena && sp - base < arena_capacity;
}
uintptr_t guest_private_stack_limit(uintptr_t sp) {
    if (!guest_stack_address(sp))
        return 0;
    size_t i = vma_find(sp);
    if (i == vma_count || sp < vmas[i].start || vmas[i].flags)
        return 0;
    for (const struct movable *m = private_maps; m; m = m->next)
        if (sp >= m->start && sp < m->end && m->prot == (ZX_VM_PERM_READ | ZX_VM_PERM_WRITE))
            return m->end < vmas[i].end ? m->end : vmas[i].end;
    return 0;
}
static uintptr_t module_elf_vaddr(const struct module *m, uintptr_t pc) {
    uintptr_t fbase = m->addr - m->offset, best = UINTPTR_MAX;
    if (m->path)
        for (size_t i = 0; i < module_count; ++i) {
            if (modules[i].offset != 0 || !modules[i].path ||
                strcmp(modules[i].path, m->path))
                continue;
            uintptr_t a = modules[i].addr, d = a > m->addr ? a - m->addr : m->addr - a;
            if (d < best) {
                best = d;
                fbase = a;
            }
        }
    return pc - fbase;
}
const char *guest_module(uintptr_t pc, uintptr_t *offset, uintptr_t *start, uintptr_t *end) {
    for (size_t i = module_count; i; --i) {
        const struct module *m = modules + i - 1;
        if (pc - m->addr >= m->size)
            continue;
        *start = m->addr;
        *end = m->addr + m->size;
        *offset = module_elf_vaddr(m, pc);
        const char *slash = strrchr(m->path, '/');
        return slash ? slash + 1 : m->path;
    }
    return NULL;
}
const char *guest_bbox_module(uintptr_t pc, uintptr_t *offset) {
    for (size_t i = module_count; i; --i) {
        const struct module *m = modules + i - 1;
        if (pc - m->addr >= m->size)
            continue;
        const char *p = m->path;
        if (!p || (strncmp(p, "/system/bin/", 12) && strncmp(p, "/system/lib64/", 14) &&
                   strncmp(p, "/system/lib/", 12) && strncmp(p, "/vendor/bin/", 12) &&
                   strncmp(p, "/vendor/lib64/", 14) && strncmp(p, "/vendor/lib/", 12) &&
                   strncmp(p, "/chipset/", 9) && strncmp(p, "/sys_prod/", 10) &&
                   strncmp(p, "/data/", 6) && strcmp(p, "/bin/init") &&
                   strcmp(p, "/bin/init_early")))
            continue;
        *offset = module_elf_vaddr(m, pc);
        return strrchr(p, '/') + 1;
    }
    return NULL;
}
int fl_guest_exec_pc(uintptr_t pc) {
    for (size_t i = 0; i < module_count; ++i)
        if (pc - modules[i].addr < modules[i].size)
            return 1;
    return 0;
}
void report_pc(int pid, uintptr_t pc) {
    for (size_t i = module_count; i; i--) {
        const struct module *m = modules + i - 1;
        if (pc - m->addr < m->size) {
            char msg[220];
            snprintf(msg, sizeof msg, "FL_MODULE pid=%d pc=%lx %.145s+%lx\n", pid, pc, m->path,
                     module_elf_vaddr(m, pc));
            zx_debug_write(msg, strlen(msg));
            break;
        }
    }
}
void reset_vm(void) {
    // jitfort_exec must revoke every active view before destroying the VM.
    while (jit_areas) {
        if (jit_areas->space->writer)
            abort();
        jit_remove_area(&jit_areas);
    }
    jit_reset_images();
    ro_seal_reset();
    vma_reset();
    discard_ring_pos = 0;
    atomic_store(&vm_ops_pos, 0);
    for (unsigned i = 0; i < 128; ++i)
        atomic_store(&vm_ops_ring[i].seq, 0);
    heap_bytes = 0;
    module_count = 0;
    param_ws_guard_reset();
    trie_diag_reset();
    if (low) {
        zx_vmar_destroy(low);
        zx_handle_close(low);
        low = 0;
    }
    if (arena) {
        zx_vmar_destroy(arena);
        zx_handle_close(arena);
        while (private_maps)
            drop_private(&private_maps);
        arena = 0;
        cursor = 0;
    }
    arena_capacity = FL_ARENA_MAX;
}
static int reserve_specific_arena(size_t offset, size_t size, void *unused) {
    (void)unused;
    zx_handle_t candidate;
    uintptr_t address;
    unsigned flags = ZX_VM_SPECIFIC | ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE |
                     ZX_VM_CAN_MAP_EXECUTE | ZX_VM_CAN_MAP_SPECIFIC;
    int status = zx_vmar_allocate(zx_vmar_root_self(), flags, offset, size, &candidate, &address);
    if (status != ZX_OK)
        return status == ZX_ERR_ACCESS_DENIED ? -13 : -12;
    arena = candidate;
    base = address;
    return 0;
}

// The producer gets the randomized default arena. Only a consumer may
// shrink it, and only before mmap/brk or a guest thread can observe it.
long guest_prelink_reserve(uintptr_t hint) {
    return guest_prelink_reserve_window(hint, ZX_HANDLE_INVALID);
}

// Takes ownership of the empty, child-local VMAR created before the runner
// was loaded. Never overwrite an existing root mapping to place the cache.
long guest_prelink_reserve_window(uintptr_t hint, uint32_t window) {
    if (arena) {
        if (window && window != arena) {
            zx_vmar_destroy(window);
            zx_handle_close(window);
        }
        return -16;
    }
    if (window) {
        zx_info_vmar_t info;
        if (zx_object_get_info(window, ZX_INFO_VMAR, &info, sizeof info, NULL, NULL) ||
            info.len != FL_ARENA_MAX || (hint && hint != info.base)) {
            zx_vmar_destroy(window);
            zx_handle_close(window);
            return -22;
        }
        arena = window;
        base = info.base;
        arena_capacity = info.len;
        cursor = 0;
    } else if (hint) {
        zx_info_vmar_t root;
        if (zx_object_get_info(zx_vmar_root_self(), ZX_INFO_VMAR, &root, sizeof root, NULL, NULL))
            return -12;
        int rc = prelink_layout(root.base, root.len, hint, reserve_specific_arena, NULL,
                                &arena_capacity, &cursor);
        if (rc)
            return rc;
    }
    if (arena && !low && !strcmp(exe_path, "/system/bin/appspawn"))
        reserve_low();
    long rc = vm_call(FL_mmap, (uint64_t[6]){0, FL_PRELINK_SPAN, 0, 0x22, -1, 0});
    if (rc < 0 || (hint && (uintptr_t)rc != hint)) {
        // Executing a new image. No prior mappings belong to this arena.
        // A failed prelink must not leave the fallback loader a partial arena.
        reset_vm();
        return rc < 0 ? rc : -12;
    }
    if (arena_capacity != FL_ARENA_MAX || cursor != FL_PRELINK_SPAN) {
        char line[100];
        snprintf(line, sizeof line, "FL_PRELINK_LAYOUT capacity=%zu shift=%zu\n",
                 arena_capacity, cursor - FL_PRELINK_SPAN);
        zx_debug_write(line, strlen(line));
    }
    return rc;
}

uint32_t guest_arena(void) { return arena; }
uint32_t guest_low_arena(void) { return low; }
size_t guest_map_cursor(void) { return cursor; }
void restore_map_state(uint32_t handle, uintptr_t start, size_t length, size_t position) {
    low = handle;
    low_start = start;
    low_end = start + length;
    cursor = position;
}
int set_arena(uint32_t h, uintptr_t address, size_t size, size_t heap, size_t position) {
    if (size > FL_ARENA_MAX || size < 4 * FL_PRELINK_SPAN || size % (2 * FL_PRELINK_SPAN) ||
        heap > size / 2 || position > size || (position & 4095) || address > UINTPTR_MAX - size)
        return -22;
    arena_capacity = size;
    heap_bytes = heap;
    arena = h;
    base = address;
    return 0;
}

static void diag_print(const char *fmt, ...) {
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (n > 0)
        zx_debug_write(line, (size_t)n < sizeof line ? (size_t)n : sizeof line - 1);
}

static void diag_probe(uintptr_t p, const struct snapshot_storage *view, size_t count,
                       uintptr_t far, uintptr_t x0) {
    uint64_t words[8] = {0};
    int unreadable = __arch_copy_from_user(words, (const void *)p, sizeof words);
    diag_print("FL_DIAGPTR p=%lx far=%lx x0=%lx unreadable=%d words=%lx %lx %lx %lx %lx %lx %lx %lx\n",
               p, far, x0, unreadable,
               words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7]);
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &view->maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || p < m->base || p - m->base >= m->size)
            continue;
        for (long j = (long)i - 1; j <= (long)i + 1; ++j) {
            if (j < 0 || (size_t)j >= count || view->maps[j].type != ZX_INFO_MAPS_TYPE_MAPPING)
                continue;
            const zx_info_maps_t *n = &view->maps[j];
            diag_print("FL_DIAGMAP probe=%lx idx=%ld base=%lx size=%lx flags=%x koid=%llu off=%lx\n", p,
                       j, n->base, n->size, n->u.mapping.mmu_flags,
                       (unsigned long long)n->u.mapping.vmo_koid, n->u.mapping.vmo_offset);
        }
        break;
    }
    for (struct movable *mv = private_maps; mv; mv = mv->next) {
        if (p >= mv->start && p < mv->end) {
            zx_info_handle_basic_t info;
            unsigned long long koid = 0;
            if (!zx_object_get_info(mv->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
                koid = (unsigned long long)info.koid;
            diag_print("FL_DIAGPRIV p=%lx start=%lx end=%lx off=%zx prot=%u vmo=%llx\n", p, mv->start,
                       mv->end, mv->offset, mv->prot, koid);
        }
    }
    for (size_t i = 0; i < vma_count; ++i) {
        if (p >= vmas[i].start && p < vmas[i].end) {
            diag_print("FL_DIAGVMA p=%lx start=%lx end=%lx flags=%x label=%.64s\n", p, vmas[i].start,
                       vmas[i].end, vmas[i].flags,
                       vmas[i].label ? vmas[i].label->text : "");
            break;
        }
    }
}

// Identify the GetWorkSpace(0) -> trie lookup seen on the commercial
// image. Only run after a fault and match the exact ARM64 call site.
// Never log the table contents, parameter key, or any permission data.
static void diag_parameter_fault(const uint64_t *x, uintptr_t pc, uintptr_t far, uintptr_t ld_base) {
    if (far != x[0] + 8)
        return;
    uintptr_t offset, lo, hi;
    const char *module = guest_module(pc, &offset, &lo, &hi);
    if (!module || strcmp(module, "libbegetutil.z.so") || offset != 0x242e8)
        return;
    uint32_t load = 0;
    if (__arch_copy_from_user(&load, (const void *)pc, sizeof load) || load != 0xf940041cu)
        return;
    uintptr_t ws = x[23], table = 0, table0 = 0, table1 = 0, next = 0;
    int root_ok = ws <= UINTPTR_MAX - 0x108 &&
                  !__arch_copy_from_user(&table, (const void *)(ws + 0x108), sizeof table);
    int stable = root_ok &&
                 !__arch_copy_from_user(&next, (const void *)(ws + 0x108), sizeof next) && next == table;
    struct snapshot_storage view __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count = 0;
    int have_maps = !snapshot_maps(&view, &count);
    if (have_maps) {
        diag_probe(ws, &view, count, far, x[0]);
        if (ws <= UINTPTR_MAX - 0x108)
            diag_probe(ws + 0x108, &view, count, far, x[0]);
        if (table)
            diag_probe(table, &view, count, far, x[0]);
    }
    // Every guest dereference uses non-faulting copy_from_user even for garbage pointers.
    int readable0 = root_ok && table &&
                    !__arch_copy_from_user(&table0, (const void *)table, sizeof table0);
    int readable1 = root_ok && table <= UINTPTR_MAX - 8 &&
                    !__arch_copy_from_user(&table1, (const void *)(table + 8), sizeof table1);
    uint64_t secret = 0;
    if (ld_base)
        __arch_copy_from_user(&secret, (const void *)(ld_base + 0x4256b8), sizeof secret);
    secret &= 0xffffffffffffULL;
    uint64_t expected0 = (((secret ^ (table & 0xffffffffffffULL)) & 0xffffffffffffULL) |
                          0x6b6b000000000000ULL);
    int self_match = readable0 && expected0 == table0;
    int x25_is_marker = ((x[25] >> 48) == 0x6b6bULL);
    uint64_t slot_va = (x[25] ^ secret) & 0xffffffffffffULL;
    uint32_t max_space = 0, ws_flags = 0;
    if (root_ok)
        __arch_copy_from_user(&max_space, (const void *)(ws + 256), sizeof max_space);
    __arch_copy_from_user(&ws_flags, (const void *)ws, sizeof ws_flags);
    unsigned recent = 0;
    for (unsigned i = 0; table && i < 128; ++i) {
        const struct vm_op_entry *e = &vm_ops_ring[i];
        uintptr_t start = e->a & 0x00ffffffffffffffUL;
        if (atomic_load_explicit(&e->seq, memory_order_acquire) && e->nr == FL_madvise &&
            e->c == 4 && !e->rc && table >= start && table - start < e->b)
            ++recent;
    }
    diag_print("FL_PARAM_FAULT ws=%lx table=%lx table0=%lx table1=%lx self_match=%d x25_is_marker=%d slot_va=%lx slot_eq_table=%d max_space=%u ws_flags=%x\n",
               ws, table, table0, table1, self_match, x25_is_marker,
               (unsigned long)slot_va, slot_va == table, max_space, ws_flags);
    diag_print("FL_PARAM_FAULT2 x25=%lx x0=%lx root=%d stable=%d r0=%d r1=%d recent=%u\n",
               x[25], x[0], root_ok, stable, readable0, readable1, recent);
    uint64_t table_koid = 0;
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &view.maps[i];
        if (m->type == ZX_INFO_MAPS_TYPE_MAPPING && table >= m->base && table - m->base < m->size) {
            table_koid = m->u.mapping.vmo_koid;
            break;
        }
    }
    if (!table_koid) {
        for (struct movable *mv = private_maps; mv && !table_koid; mv = mv->next) {
            if (table >= mv->start && table < mv->end) {
                zx_info_handle_basic_t info;
                if (!zx_object_get_info(mv->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
                    table_koid = info.koid;
            }
        }
    }
    unsigned total = discard_ring_pos, first_idx = total > DISCARD_RING_SIZE ? total - DISCARD_RING_SIZE : 0, matches = 0;
    for (unsigned k = first_idx; k < total; ++k) {
        const struct discard_record *r = &discard_ring[k & (DISCARD_RING_SIZE - 1)];
        if (table_koid && r->vmo_koid == table_koid) {
            ++matches;
            diag_print("FL_PARAM_DISCARD koid=%llx off=%llx len=%llx op=%d\n",
                       (unsigned long long)r->vmo_koid, (unsigned long long)r->offset,
                       (unsigned long long)r->len, r->op);
        }
    }
    diag_print("FL_PARAM_DISCARD_SUM koid=%llx matches=%u total=%u\n",
               (unsigned long long)table_koid, matches, total);
}

static void diag_alloc_page(const char *role, uintptr_t p, const struct snapshot_storage *view, size_t count) {
    if (!inside(p & ~4095UL, 4096))
        return;
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &view->maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || p - m->base >= m->size)
            continue;
        uint64_t id = m->u.mapping.vmo_koid, off = m->u.mapping.vmo_offset + (p - m->base);
        unsigned zeros = 0, hints = 0, last = 0;
        for (unsigned j = 0; j < DISCARD_RING_SIZE && j < discard_ring_pos; ++j) {
            const struct discard_record *r = &discard_ring[(discard_ring_pos - 1 - j) & (DISCARD_RING_SIZE - 1)];
            if (r->vmo_koid != id || off - r->offset >= r->len)
                continue;
            if (r->op == 3)
                ++hints;
            else if (!zeros++)
                last = discard_ring_pos - j;
        }
        int retained = 0;
        for (struct movable *a = private_maps; a; a = a->next) {
            if (p < a->start || p >= a->end)
                continue;
            zx_info_handle_basic_t info;
            retained = !zx_object_get_info(a->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) &&
                       info.koid == id && off == a->offset + (p - a->start) ? 1 : -1;
            break;
        }
        diag_print("FL_ALLOC_PAGE role=%s koid=%llu off=%llx retained=%d zero=%u hint=%u last=%u total=%u\n",
                   role, (unsigned long long)id, (unsigned long long)off, retained, zeros, hints, last, discard_ring_pos);
        return;
    }
}

// Run immediately after taking gate. Distinguish multiple VMAs of one VMO
// from actual aliases of the same byte. A missing retained handle says
// nothing about COW, so report unknown instead of a false negative.
void guest_memory_trap_maps(uintptr_t far, uintptr_t sp, uintptr_t object, uintptr_t arena_ptr) {
    struct snapshot_storage view __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count = 0;
    if (snapshot_maps(&view, &count)) {
        diag_print("FL_TRAP_MAP snapshot=failed\n");
        return;
    }
    const uintptr_t probes[] = {far, sp, object, arena_ptr};
    const char *roles[] = {"far", "sp", "object", "arena"};
    for (unsigned k = 0; k < sizeof probes / sizeof probes[0]; ++k) {
        uintptr_t p = probes[k];
        if (!p && k > 1)
            continue;
        size_t i;
        for (i = 0; i < count; ++i) {
            const zx_info_maps_t *m = view.maps + i;
            if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || p - m->base >= m->size)
                continue;
            uint64_t id = m->u.mapping.vmo_koid;
            uint64_t off = m->u.mapping.vmo_offset + p - m->base;
            unsigned maps = 0, aliases = 0;
            for (size_t j = 0; j < count; ++j) {
                const zx_info_maps_t *n = view.maps + j;
                if (n->type == ZX_INFO_MAPS_TYPE_MAPPING && n->u.mapping.vmo_koid == id) {
                    ++maps;
                    if (j != i && off - n->u.mapping.vmo_offset < n->size)
                        ++aliases;
                }
            }
            int cow = -1;
            for (struct movable *a = private_maps; a; a = a->next) {
                if (p < a->start || p >= a->end)
                    continue;
                zx_info_vmo_t info;
                if (!zx_object_get_info(a->vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL) &&
                    info.koid == id && off == a->offset + (p - a->start))
                    cow = !!(info.flags & ZX_INFO_VMO_IS_COW_CLONE);
                break;
            }
            diag_print("FL_TRAP_MAP role=%s addr=%lx koid=%llu off=%llx cow=%d maps=%u aliases=%u\n",
                       roles[k], p, (unsigned long long)id, (unsigned long long)off, cow, maps, aliases);
            diag_alloc_page(roles[k], p, &view, count);
            break;
        }
        if (i == count)
            diag_print("FL_TRAP_MAP role=%s addr=%lx unmapped=1\n", roles[k], p);
    }
}

static int ffrt_read(void *dst, uintptr_t addr, size_t len) {
    if (!inside(addr & ~4095UL, (addr & 4095) + len))
        return -1;
    return liblinux_pal_copy_from_user(dst, (const void *)addr, len);
}
#include "param-trie-diag.inc"
static void trie_diag_reset(void) {
    trie_good = (struct trie_path){0};
    trie_reports = 0;
}
#include "ffrt-pool.inc"

static void diag_ffrt(unsigned child, const char *stage, const struct snapshot_storage *view, size_t count) {
    uintptr_t image = 0;
    for (size_t i = 0; i < vma_count; ++i) {
        const struct vma_region *r = &vmas[i];
        if (!r->offset && (r->flags & VMA_FILE) && r->label &&
            !strcmp(r->label->text, "/system/lib64/ndk/libffrt.so") &&
            inside(r->start, 0xcd000) && ffrt_signature(r->start)) {
            image = r->start;
            break;
        }
    }
    if (!image) {
        diag_print("FL_FFRT_POOL pid=%u phase=%s state=no-image-match\n", child, stage);
        return;
    }
    struct snapshot_storage restored __attribute__((cleanup(free_snapshot_storage))) = {0};
    for (unsigned q = 0; q < 2; ++q) {
        uintptr_t fn = 0;
        if (ffrt_read(&fn, image + (q ? 0xc4c20 : 0xc4be0), sizeof fn) ||
            (q ? fn != image + 0x9eda0 : (fn != image + 0x9e344 && fn != image + 0xa9b30))) {
            diag_print("FL_FFRT_POOL pid=%u phase=%s task=%s state=no-factory-match\n",
                       child, stage, q ? "queue" : "cpu");
            continue;
        }
        int h = fn == image + 0xa9b30;
        uintptr_t pool = image + (q ? 0xc5248 : h ? 0xcbc18 : 0xc3110);
        struct ffrt_sample sample;
        const char *status = ffrt_sample_pool(pool, q ? 632 : 608, &sample);
        const struct ffrt_pool *p = &sample.pool;
        diag_print("FL_FFRT_POOL pid=%u phase=%s task=%s state=%s count=%lu slots=%lu zero=%u foreign=%u dup=%u tail=%s past=%s\n",
                   child, stage, q ? "queue" : h ? "hcpu" : "scpu", status,
                   (unsigned long)p->count, (unsigned long)((p->end - p->begin) / 8),
                   sample.zero, sample.foreign, sample.duplicate, sample.tail, sample.past);
        if (strcmp(status, "sampled"))
            continue;
        if (!view) {
            // The restore has no map snapshot yet. Take one only if there
            // is actually a pool, and reuse it for both task types.
            if (snapshot_region(&restored, &count, arena))
                return;
            view = &restored;
        }
        diag_alloc_page("ffrt-pool", pool, view, count);
        diag_alloc_page("ffrt-cache", p->begin, view, count);
        if (p->end < p->limit && (p->end ^ p->begin) >= 4096)
            diag_alloc_page("ffrt-past", p->end, view, count);
        diag_alloc_page("ffrt-slab", p->slab, view, count);
    }
}

void guest_ffrt_fork_probe(unsigned child, const struct snapshot_storage *view, size_t count) {
    diag_ffrt(child, view ? "parent" : "child", view, count);
}

#include "slab-diag.inc"
static void diag_alloc_fault(const uint64_t *x, uintptr_t pc, uintptr_t ld,
                             const struct snapshot_storage *view, size_t count) {
    uintptr_t site = pc - ld;
    uint32_t insn;
    if (!ld || (site != 0xbdbd0 && site != 0xf7454 && site != 0xbb91c) ||
        __arch_copy_from_user(&insn, (const void *)pc, sizeof insn))
        return;
    uintptr_t object;
    if (site == 0xf7454 && insn == 0xf9402508) {
        diag_alloc_page("extent", x[20], view, count);
        diag_alloc_page("eset", x[19], view, count);
        object = x[24];
    } else if (site == 0xbb91c && insn == 0xd4200020) {
        diag_alloc_page("slab", x[21], view, count);
        diag_slab(x, ld, view, count);
        object = x[22];
    } else if (site == 0xbdbd0 && insn == 0xf9400009)
        object = x[19];
    else
        return;
    if (!inside(object & ~4095UL, 4096))
        return;
    diag_alloc_page("object", object, view, count);
    uintptr_t slot = ld + 0x223730 + 120 + ((object >> 30) & 0x3ffff) * 8, leaf;
    if (__arch_copy_from_user(&leaf, (const void *)slot, sizeof leaf) || (leaf & 7) ||
        leaf > UINTPTR_MAX - (2UL << 20))
        return;
    uintptr_t entry = leaf + ((object >> 12) & 0x3ffff) * 8;
    uintptr_t page = entry & ~4095UL;
    uint64_t entries[512];
    if (!inside(page, 4096) || __arch_copy_from_user(entries, (const void *)page, sizeof entries))
        return;
    diag_alloc_page("leaf", entry, view, count);
    unsigned used = 0;
    for (unsigned i = 0; i < 512; ++i)
        used += !!entries[i];
    uint64_t value = entries[(entry - page) / 8];
    diag_print("FL_ALLOC_TREE site=%lx present=%u used=%u same_slab=%d\n", site, !!value, used,
               site == 0xbb91c && value ? (value & 0xffffffffff80UL) == x[21] : -1);
    if (value)
        diag_alloc_page("edata", value & 0xffffffffff80UL, view, count);
}

int guest_shared_eof_fault(uintptr_t addr) {
    size_t i = vma_find(addr);
    if (i >= vma_count || vmas[i].start > addr || !(vmas[i].flags & VMA_FILE) ||
        !vmas[i].shared_view)
        return 0;
    const struct vma_region *r = &vmas[i];
    uint64_t cap;
    if (zx_vmo_get_size(r->shared_view->inherited, &cap))
        return 0;
    uint64_t off = r->offset + (addr - r->start);
    diag_print("FL_WS_FAULT koid=%lu addr=%lx off=%lu cap=%lu\n",
               (unsigned long)r->shared_view->parameter, addr, (unsigned long)off, (unsigned long)cap);
    return fl_ws_beyond_eof(off, cap);
}

static void diag_fault_registers(const uint64_t *x, uintptr_t far, uintptr_t sp, uintptr_t pc,
                                 uintptr_t ld_base) {
    diag_parameter_fault(x, pc, far, ld_base);
    diag_print("FL_DIAGREG ld=%lx pc=%lx far=%lx sp=%lx x0=%lx x1=%lx x2=%lx x3=%lx\n", ld_base, pc, far,
               sp, x[0], x[1], x[2], x[3]);
    for (unsigned i = 4; i < 30; i += 4)
        diag_print("FL_DIAGREG x%u=%lx x%u=%lx x%u=%lx x%u=%lx\n", i, x[i], i + 1, x[i + 1], i + 2,
                   x[i + 2], i + 3, x[i + 3]);
    diag_print("FL_DIAGREG x30=%lx cursor=%zx arena_base=%lx arena_cap=%zx\n", x[30], cursor, base,
               arena_capacity);
    struct snapshot_storage view __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count = 0;
    int have_maps = !snapshot_maps(&view, &count);
    if (x[0] == 108 && (far == 0xac || far == 0x7c)) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        diag_ffrt(pid, "fault", have_maps ? &view : NULL, count);
    }
    uint64_t slot_ptr = 0;
    if (!__arch_copy_from_user(&slot_ptr, (const void *)x[22], sizeof slot_ptr))
        diag_print("FL_DIAGSLOT [x22]=%lx\n", slot_ptr);
    else
        diag_print("FL_DIAGSLOT [x22] unreadable x22=%lx\n", x[22]);
    if (have_maps) {
        trie_diag(atomic_load(&vm_ops_pos), ld_base, pc - ld_base, sp, &view, count);
        diag_alloc_fault(x, pc, ld_base, &view, count);
        diag_probe(far, &view, count, far, x[0]);
        uint64_t mw[3] = {0};
        diag_probe(x[8], &view, count, far, x[0]);
        if (!__arch_copy_from_user(mw, (const void *)x[8], sizeof mw)) {
            if (mw[0] > 4096 && !(mw[0] >> 56))
                diag_probe(mw[0], &view, count, far, x[0]);
            if (mw[2] > 4096 && !(mw[2] >> 56))
                diag_probe(mw[2], &view, count, far, x[0]);
        }
    }
    // musl mallocng lock accounting offsets for the ROM ld-musl build.
    uint8_t need_locks = 0;
    uint32_t threads_minus_1 = 0, malloc_lock = 0;
    uint64_t free_meta_head = 0;
    if (ld_base) {
        __arch_copy_from_user(&need_locks, (const void *)(ld_base + 0x4fa6b3), sizeof need_locks);
        __arch_copy_from_user(&threads_minus_1, (const void *)(ld_base + 0x4fa6b4),
                              sizeof threads_minus_1);
        __arch_copy_from_user(&malloc_lock, (const void *)(ld_base + 0x4f81f8), sizeof malloc_lock);
        __arch_copy_from_user(&free_meta_head, (const void *)(ld_base + 0x4f8200 + 16),
                              sizeof free_meta_head);
    }
    diag_print("FL_MALLOC_LOCK need_locks=%u t_minus_1=%u mlock=%x free_meta_head=%lx\n",
               need_locks, threads_minus_1, malloc_lock, (unsigned long)free_meta_head);
}

void guest_memory_fault_diag(const uint64_t *x, uintptr_t far, uintptr_t sp, uintptr_t pc,
                             uintptr_t ld_base) {
    // On a protector failure the comparison register can contain the guard.
    if (!ld_base || pc - ld_base != 0xb78e4 || far)
        diag_fault_registers(x, far, sp, pc, ld_base);
    for (unsigned fd = 0; fd < 512; ++fd) {
        const struct file *f = by_fd(fd);
        if (f && f->path && f->path[0])
            diag_print("FL_DIAGFD fd=%u mode=%x path=%.110s\n", fd, f->mode, f->path);
    }
    unsigned total = atomic_load_explicit(&vm_ops_pos, memory_order_acquire);
    unsigned first = total > 128 ? total - 127 : 1;
    for (unsigned seq = first; seq <= total; ++seq) {
        const struct vm_op_entry *e = &vm_ops_ring[(seq - 1) & 127];
        if (atomic_load_explicit(&e->seq, memory_order_acquire) != seq)
            continue;
        diag_print("FL_VMOP seq=%u nr=%ld a=%lx b=%lx c=%lx d=%lx off=%lx rc=%lx tid=%u pc=%lx lr=%lx\n",
                   e->seq, e->nr, e->a, e->b, e->c, e->d, e->off, e->rc,
                   e->caller.tid, e->caller.pc, e->caller.lr);
    }
}
