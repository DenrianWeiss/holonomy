// SPDX-License-Identifier: GPL-2.0-only
// Huawei 6.6 kernel/sys.c prctl_set_vma and mm/madvise.c madvise_walk_vmas.
// VMO names are object-wide. Linux names apply to individual mappings
// or subranges, so track them under the guest VM gate.
#include <liblinux/fl_port.h>
enum { VMA_FILE = 1, VMA_SHARED = 2, VMA_ROM_NX = 4, VMA_CODE = 8, VMA_SWITCH = 16, VMA_NAME_MAX = 80 };
struct vma_label {
    size_t refs;
    zx_koid_t parameter;
    zx_handle_t inherited;
    char text[];
};
struct vma_region {
    uintptr_t start, end;
    uint64_t offset;
    unsigned flags;
    struct vma_label *label;
    unsigned private_copy; // local provenance, never imported from fork metadata
    struct vma_label *shared_view; // retained VMO independent of PR_SET_VMA names
};
static struct vma_region *vmas;
static size_t vma_count, vma_capacity;
static int vma_reserve(size_t need) {
    if (need <= vma_capacity)
        return 0;
    if (need > SIZE_MAX / sizeof *vmas / 2)
        return -12;
    size_t cap = need < 32 ? 64 : need * 2;
    void *p = realloc(vmas, cap * sizeof *vmas);
    if (!p)
        return -12;
    vmas = p;
    vma_capacity = cap;
    return 0;
}
static struct vma_label *vma_text(const char *name) {
    size_t n = strlen(name) + 1;
    struct vma_label *label = malloc(sizeof *label + n);
    if (label) {
        label->refs = 1;
        label->parameter = 0;
        label->inherited = 0;
        memcpy(label->text, name, n);
    }
    return label;
}
static void vma_put(struct vma_label *label) {
    if (label && !--label->refs) {
        if (label->inherited)
            zx_handle_close(label->inherited);
        free(label);
    }
}
static size_t vma_find(uintptr_t p) {
    size_t lo = 0, hi = vma_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vmas[mid].end <= p)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
static int vma_rom_nx(uintptr_t start, size_t len) {
    for (size_t i = vma_find(start); i < vma_count && vmas[i].start < start + len; ++i)
        if (vmas[i].flags & VMA_ROM_NX)
            return 1;
    return 0;
}
// The name is internal provenance, never part of the public maps label.
static int parameter_path(const char *path) {
    static const char prefix[] = "/dev/__parameters__/";
    return !strncmp(path, prefix, sizeof prefix - 1) && path[sizeof prefix - 1] &&
           !strpbrk(path + sizeof prefix - 1, "/\n\r\t");
}
// Bind to the actual VMO installed by restore_guest. No descriptor number,
// koid or handle from the serialized label is trusted. Take ownership
// of the original restricted view for the lifetime of this mapping.
static int bind_parameter_view(uintptr_t addr, uint32_t vmo) {
    size_t i = vma_find(addr);
    if (i == vma_count || addr < vmas[i].start)
        return -22;
    struct vma_label *label = vmas[i].label;
    if (!(vmas[i].flags & VMA_FILE) || !label || !parameter_path(label->text)) {
        if (!(vmas[i].flags & VMA_SHARED))
            return -22;
        if (!vmas[i].shared_view)
            vmas[i].shared_view = vma_text("");
        label = vmas[i].shared_view;
        if (!label)
            return -12;
    }
    zx_info_handle_basic_t info;
    if (zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -9;
    if (label->parameter) {
        if (label->parameter != info.koid)
            return -22;
        zx_handle_close(vmo);
        return 0;
    }
    if ((info.rights & ZX_RIGHT_WRITE) && !(info.rights & ZX_RIGHT_DUPLICATE))
        return -13;
    label->inherited = vmo;
    label->parameter = info.koid;
    return 0;
}
int bind_parameter_mapping(uintptr_t addr, uint32_t vmo) {
    int rc = bind_parameter_view(addr, vmo);
    if (rc)
        zx_handle_close(vmo);
    return rc;
}
const char *inherited_parameter(uintptr_t addr, uint64_t koid, uint32_t **view) {
    size_t i = vma_find(addr);
    if (koid && i < vma_count && addr >= vmas[i].start && vmas[i].shared_view &&
        vmas[i].shared_view->parameter == koid) {
        *view = &vmas[i].shared_view->inherited;
        return ""; // no parameter-service fallback for anonymous objects
    }
    if (!koid || i == vma_count || addr < vmas[i].start || !vmas[i].label ||
        vmas[i].label->parameter != koid)
        return NULL;
    *view = &vmas[i].label->inherited;
    return vmas[i].label->text;
}
int guest_vma_lookup(uintptr_t addr, struct guest_vma_info *out) {
    size_t i = vma_find(addr);
    if (i == vma_count || addr < vmas[i].start) {
        *out = (struct guest_vma_info){.end = i < vma_count ? vmas[i].start : 0};
        return 0;
    }
    const struct vma_region *r = &vmas[i];
    *out = (struct guest_vma_info){
        .start = r->start, .end = r->end, .offset = r->flags ? r->offset + (addr - r->start) : 0,
        .name = r->label && (!(r->flags & VMA_FILE) || !parameter_path(r->label->text))
                    ? r->label->text : NULL,
        .shared = !!(r->flags & VMA_SHARED), .file = !!(r->flags & VMA_FILE)
    };
    return 1;
}
// Reserve room for splits before changing the actual address space.
static void vma_insert(size_t i, struct vma_region r) {
    memmove(vmas + i + 1, vmas + i, (vma_count - i) * sizeof r);
    vmas[i] = r;
    ++vma_count;
}
static size_t vma_split(uintptr_t addr) {
    size_t i = vma_find(addr);
    if (i < vma_count && vmas[i].start < addr) {
        struct vma_region tail = vmas[i];
        vmas[i].end = addr;
        tail.offset += addr - tail.start;
        tail.start = addr;
        if (tail.label)
            ++tail.label->refs;
        if (tail.shared_view)
            ++tail.shared_view->refs;
        vma_insert(++i, tail);
    }
    return i;
}
static void vma_erase(size_t first, size_t limit) {
    if (first == limit)
        return;
    for (size_t i = first; i < limit; ++i) {
        vma_put(vmas[i].label);
        vma_put(vmas[i].shared_view);
    }
    memmove(vmas + first, vmas + limit, (vma_count - limit) * sizeof *vmas);
    vma_count -= limit - first;
}
// The current driver exposes one receive arena per runner (/dev/binder).
// This association belongs to a mapping, never an fd. A partial unmap
// closes the allocator just like binder_vma_close: other fragments stay
// mapped but no longer constitute a contiguous receive buffer.
static uintptr_t binder_start, binder_end;
static void binder_install(zx_handle_t v, uintptr_t address, size_t bytes) {
    binder_mapping(v, address, bytes);
    binder_start = address;
    binder_end = address + bytes;
}
static void binder_forget(uintptr_t start, uintptr_t end) {
    if (binder_end && start < end && start < binder_end && end > binder_start)
        binder_install(0, 0, 0);
}
static size_t vma_forget(uintptr_t start, uintptr_t end) {
    binder_forget(start, end);
    size_t first = vma_split(start);
    vma_erase(first, vma_split(end));
    return first;
}
static void vma_reset(void) {
    binder_forget(0, UINTPTR_MAX);
    vma_erase(0, vma_count);
    free(vmas);
    vmas = NULL;
    vma_capacity = 0;
}
// HAP library mappings are backed by archive members outside the ROM index.
// Keep their validated names across fork for maps and ELF stack unwinding.
extern int fl_haplib_mapping(const struct file *, const char *) __attribute__((weak));
static int vma_hap_path(const struct file *file, const char *path) {
    return fl_haplib_mapping && fl_haplib_mapping(file, path);
}
static int vma_public_path(const char *path) {
    return (!strncmp(path, "/system/", 8) || !strncmp(path, "/vendor/", 8) ||
            !strncmp(path, "/chipset/", 9)) && !strstr(path, "/../") &&
           !strpbrk(path, "\r\n\t");
}
// The load bias of a normal ET_DYN with a zero-based first PT_LOAD
// is the address of its offset-zero mapping. Other segments frequently
// have p_vaddr != p_offset. Walk metadata, never guest pages. The gate
// protects this view during relocation, fork and concurrent unmapping.
uintptr_t guest_vma_image_base(uintptr_t pc) {
    size_t i = vma_find(pc);
    if (i == vma_count || pc < vmas[i].start || !(vmas[i].flags & VMA_FILE) ||
        !vmas[i].label || (!vma_public_path(vmas[i].label->text) && !vma_hap_path(NULL, vmas[i].label->text)))
        return 0;
    const char *name = vmas[i].label->text;
    for (unsigned n = 0; n < 64; ++n) {
        const struct vma_region *r = &vmas[i];
        if (pc - r->start > (512UL << 20))
            break;
        if ((r->flags & VMA_FILE) && !r->offset && r->label &&
            !strcmp(name, r->label->text))
            return r->start;
        if (!i)
            break;
        --i;
    }
    return 0;
}
static struct vma_region *vma_record(uintptr_t start, size_t size, unsigned flags,
                       uint64_t offset, const struct file *file) {
    size_t i = vma_forget(start, start + size);
    struct vma_label *label = NULL;
    if (file && file->path && (parameter_path(file->path) || vma_hap_path(file, file->path) ||
        (vma_public_path(file->path) && lookup(file->path) == file)))
        label = vma_text(file->path);
    vma_insert(i, (struct vma_region){start, start + size, offset, flags, label, 0, NULL});
    return &vmas[i];
}
static int vma_valid_name(const char *s) {
    for (; *s; ++s)
        if ((unsigned char)*s < 32 || (unsigned char)*s >= 127 || strchr("\\\x60$[]", *s))
            return 0;
    return 1;
}
static int vma_same_name(const struct vma_label *a, const struct vma_label *b) {
    return a == b || (a && b && !strcmp(a->text, b->text));
}
// Initial PT_LOAD segments live in the guest code VMARs outside the mmap
// registry. A range gap in vmas is only acceptable when Zircon still maps it
// inside guest-owned memory; unmapped holes keep Linux's deferred ENOMEM.
struct vma_hole_scan {
    struct snapshot_storage snap;
    size_t count, cursor;
    uintptr_t regions[3], requested_end;
    size_t lengths[3];
    unsigned nregions;
    int ready, snap_rc;
};
static void vma_hole_scan_free(struct vma_hole_scan *s) {
    free_snapshot_storage(&s->snap);
}
static void vma_hole_scan_init(struct vma_hole_scan *s, uintptr_t start) {
    // One forward cursor is shared by every gap in this operation. Narrow
    // only when the entire remaining interval fits in a single VMAR.
    size_t len = s->requested_end - start;
    zx_handle_t target = inside(start, len) ? arena :
                         low && low_range(start, len) ? low : ZX_HANDLE_INVALID;
    for (unsigned j = 0; !target && j < 3; ++j) {
        zx_handle_t h = guest_code_region(j);
        zx_info_vmar_t info;
        if (h && h != ZX_HANDLE_INVALID &&
            !zx_object_get_info(h, ZX_INFO_VMAR, &info, sizeof info, NULL, NULL)) {
            s->regions[s->nregions] = info.base;
            s->lengths[s->nregions++] = info.len;
            if (start >= info.base && len <= info.len && start - info.base <= info.len - len)
                target = h;
        }
    }
    size_t hint = target == arena || target == low ? vma_count + 128 : 128;
    int scoped = target && !snapshot_vmars(&s->snap, &s->count, &target, 1, hint);
    if (!scoped)
        s->snap_rc = snapshot_maps(&s->snap, &s->count);
#ifdef __Fuchsia__
    static unsigned samples[2];
    unsigned n = ++samples[scoped];
    if (n && !(n & (n - 1))) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        char text[128];
        int bytes = snprintf(text, sizeof text, "FL_NAME_MAPS pid=%u scoped=%d n=%u maps=%zu rc=%d\n",
                             pid, scoped, n, s->count, s->snap_rc);
        if (bytes > 0 && (size_t)bytes < sizeof text)
            zx_debug_write(text, (size_t)bytes);
    }
#endif
    s->ready = 1;
}
// Zircon process maps are ordered by base. Since pos advances monotonically
// across every hole of one PR_SET_VMA call, a forward cursor skips each map
// record at most once without allocating an index array.
static int vma_guest_mapped(uintptr_t start, uintptr_t end, struct vma_hole_scan *scan) {
    if (start >= end)
        return 1;
    if (!scan->ready)
        vma_hole_scan_init(scan, start);
    if (scan->snap_rc)
        return 0;
    for (uintptr_t pos = start; pos < end;) {
        while (scan->cursor < scan->count) {
            const zx_info_maps_t *m = &scan->snap.maps[scan->cursor];
            if (m->type != ZX_INFO_MAPS_TYPE_MAPPING) {
                if (m->base > pos)
                    break;
                ++scan->cursor;
                continue;
            }
            if (m->base + m->size <= pos) {
                ++scan->cursor;
                continue;
            }
            break;
        }
        if (scan->cursor >= scan->count)
            return 0;
        const zx_info_maps_t *m = &scan->snap.maps[scan->cursor];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || m->base > pos || pos - m->base >= m->size)
            return 0;
        uintptr_t limit = m->base + m->size < end ? m->base + m->size : end;
        int owned = inside(pos, limit - pos) || (low && low_range(pos, limit - pos));
        for (unsigned j = 0; !owned && j < scan->nregions; ++j)
            if (pos >= scan->regions[j] && pos - scan->regions[j] < scan->lengths[j] &&
                limit - pos <= scan->lengths[j] - (pos - scan->regions[j]))
                owned = 1;
        if (!owned)
            return 0;
        pos = limit;
    }
    return 1;
}
int guest_vma_set_name(uintptr_t start, size_t size, uintptr_t user_name) {
    char name[VMA_NAME_MAX];
    if (user_name) {
        long rc = strncpy_from_user_nofault(name, (const void *)user_name, sizeof name);
        if (rc)
            return rc == -36 ? -22 : -14;
        if (!vma_valid_name(name))
            return -22;
    }
    size_t len = (size + 4095) & ~4095UL;
    if ((start & 4095) || (size && !len) || len > UINTPTR_MAX - start)
        return -22;
    if (!len)
        return 0;
    struct vma_label *label = user_name ? vma_text(name) : NULL;
    if (user_name && !label)
        return -12;
    struct vma_hole_scan holes __attribute__((cleanup(vma_hole_scan_free))) = {.requested_end = start + len};
    if (vma_reserve(vma_count + 2)) {
        vma_put(label);
        return -12;
    }
    // Holes cause a deferred ENOMEM. A file stops the walk with EBADF.
    uintptr_t end = start + len;
    int rc = 0;
    size_t first = vma_find(start), i = first;
    while (start < end) {
        if (i == vma_count || vmas[i].start >= end) {
            if (!vma_guest_mapped(start, end, &holes))
                rc = -12;
            break;
        }
        if (start < vmas[i].start) {
            uintptr_t limit = vmas[i].start < end ? vmas[i].start : end;
            if (!vma_guest_mapped(start, limit, &holes))
                rc = -12;
            start = limit;
            continue;
        }
        if (vmas[i].flags & VMA_FILE) {
            rc = -9;
            break;
        }
        if (!vma_same_name(vmas[i].label, label)) {
            if (vmas[i].start < start)
                i = vma_split(start);
            if (vmas[i].end > end)
                vma_split(end);
            vma_put(vmas[i].label);
            vmas[i].label = label;
            if (label)
                ++label->refs;
        }
        start = vmas[i++].end;
    }
    vma_put(label);
    // Rejoin adjacent parts of the same mapping after replacement/removal in
    // one in-place compaction pass over the exact window of the old loop.
    // Moved slots transfer their references; merged slots drop theirs once;
    // stale copies beyond the new vma_count are never read or released.
    size_t old_count = vma_count;
    size_t w_start = first ? first - 1 : 0;
    size_t w_limit = i + 1 < old_count ? i + 1 : old_count;
    if (w_start < w_limit) {
        size_t write = w_start;
        for (size_t r = w_start + 1; r < w_limit; ++r) {
            struct vma_region *a = &vmas[write], *b = &vmas[r];
            if (!(a->flags & VMA_FILE) && a->shared_view == b->shared_view &&
                a->flags == b->flags && a->end == b->start &&
                a->offset + (a->end - a->start) == b->offset &&
                vma_same_name(a->label, b->label)) {
                a->end = b->end;
                vma_put(b->label);
                vma_put(b->shared_view);
            } else {
                ++write;
                if (write != r)
                    vmas[write] = *b;
            }
        }
        size_t new_w_end = write + 1;
        size_t tail_n = old_count - w_limit;
        memmove(vmas + new_w_end, vmas + w_limit, tail_n * sizeof *vmas);
        vma_count = new_w_end + tail_n;
    }
    return rc;
}

// A single compact write per fork. Never copy pointers into a snapshot.
struct vma_wire {
    uint64_t start, end, offset;
    uint32_t flags, len;
};
static size_t vma_text_size(const struct vma_region *r) {
    return r->label ? strlen(r->label->text) + 1 : 0;
}
int guest_vma_save(uint32_t vmo, size_t *off, size_t *bytes) {
    *bytes = 0;
    for (size_t i = 0; i < vma_count; ++i) {
        size_t size = sizeof(struct vma_wire) + vma_text_size(vmas + i);
        if (*bytes > SIZE_MAX - size)
            return -12;
        *bytes += size;
    }
    if (!*bytes)
        return 0;
    if (*off > SIZE_MAX - *bytes || zx_vmo_set_size(vmo, *off + *bytes))
        return -12;
    unsigned char *buf = malloc(*bytes);
    if (!buf)
        return -12;
    size_t pos = 0;
    for (size_t i = 0; i < vma_count; ++i) {
        struct vma_region *r = vmas + i;
        struct vma_wire w = {r->start, r->end, r->offset, r->flags, vma_text_size(r)};
        memcpy(buf + pos, &w, sizeof w);
        pos += sizeof w;
        if (w.len) {
            memcpy(buf + pos, r->label->text, w.len);
            pos += w.len;
        }
    }
    int rc = zx_vmo_write(vmo, buf, *off, *bytes);
    free(buf);
    if (!rc)
        *off += *bytes;
    return rc;
}
int guest_vma_restore(uint32_t vmo, size_t end, size_t bytes) {
    if (!bytes)
        return 0;
    if (vma_count || bytes > end)
        return -22;
    unsigned char *buf = malloc(bytes);
    if (!buf)
        return -12;
    if (zx_vmo_read(vmo, buf, end - bytes, bytes))
        goto fail;
    for (size_t pos = 0; pos < bytes;) {
        struct vma_wire w;
        if (bytes - pos < sizeof w)
            goto fail;
        memcpy(&w, buf + pos, sizeof w);
        pos += sizeof w;
        if ((w.flags > 7 && w.flags != VMA_CODE && w.flags != (VMA_CODE | VMA_SWITCH)) || ((w.flags & VMA_ROM_NX) && !(w.flags & VMA_FILE)) || w.end <= w.start || (w.end & 4095) ||
            (vma_count && vmas[vma_count - 1].end > w.start) ||
            (!inside(w.start, w.end - w.start) && !(low && low_range(w.start, w.end - w.start))) ||
            w.len > bytes - pos || w.len > (w.flags & VMA_FILE ? 512 : VMA_NAME_MAX) ||
            vma_reserve(vma_count + 1))
            goto fail;
        struct vma_label *label = NULL;
        if (w.len) {
            char *text = (char *)buf + pos;
            if (text[w.len - 1] || memchr(text, 0, w.len - 1) ||
                !(w.flags & VMA_FILE ? vma_public_path(text) || parameter_path(text) || vma_hap_path(NULL, text)
                                    : vma_valid_name(text)))
                goto fail;
            label = vma_text(text);
            if (!label)
                goto fail;
            pos += w.len;
        }
        vmas[vma_count++] = (struct vma_region){w.start, w.end, w.offset, w.flags, label, 0, NULL};
    }
    free(buf);
    return 0;
fail:
    free(buf);
    vma_reset();
    return -22;
}
