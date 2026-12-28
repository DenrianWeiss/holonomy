// SPDX-License-Identifier: GPL-2.0-only
// Like Starnix MappingName, use guest metadata for names and sharing.
// ZX_INFO_PROCESS_MAPS spans both execution modes. Only the VMARs used by
// guest load(), new_stack() and vm_call() can establish guest provenance.
#include <elf.h>
#include <zircon/process.h>
#include "mapping-snapshot.inc"

extern uint32_t guest_code_region(unsigned index);

static const struct file *pm_public_image(const char *path) {
    if (!path || (!image_mount_path(path) && !below(path, "/chipset") &&
                  strcmp(path, "/bin/init") &&
                  strcmp(path, "/init") && strcmp(path, "/lib/ld-musl-aarch64.so.1")))
        return NULL;
    if (strlen(path) >= 512 || strpbrk(path, "\r\n\t") || strstr(path, "/../") ||
        strstr(path, "/./") || strstr(path, "//"))
        return NULL;
    const struct file *f = lookup(path);
    if (!f || !f->data || (f->mode >> 12) != 8)
        return NULL;
    // Avoid reporting a source path hidden after pivot_root or chroot.
    return guest_exec_lookup(path) == f ? f : NULL;
}

// The pager may split a PT_LOAD into multiple mappings. Their backing VMO
// offsets can be offsets into the commercial volume, never expose those.
static uint64_t pm_image_offset(const struct file *f, uintptr_t relative) {
    Elf64_Ehdr eh;
    if (f->size < sizeof eh)
        return 0;
    memcpy(&eh, f->data, sizeof eh);
    if (eh.e_type != ET_DYN || eh.e_phentsize != sizeof(Elf64_Phdr) ||
        eh.e_phoff > f->size || eh.e_phnum > (f->size - eh.e_phoff) / sizeof(Elf64_Phdr))
        return 0;
    for (unsigned i = 0; i < eh.e_phnum; ++i) {
        Elf64_Phdr ph;
        memcpy(&ph, f->data + eh.e_phoff + i * sizeof ph, sizeof ph);
        uintptr_t first = ph.p_vaddr & ~4095UL;
        if (ph.p_type == PT_LOAD && relative >= first &&
            (relative < ph.p_vaddr || relative - ph.p_vaddr < ph.p_memsz) &&
            ph.p_offset <= f->size && relative - first <= UINT64_MAX - ph.p_offset)
            return (ph.p_offset & ~4095UL) + relative - first;
    }
    return 0;
}

// Linux 6.6 fs/proc/task_mmu.c show_map_vma. The device and inode fields
// remain anonymous until the VFS provides guest-owned mapping identities.
static int pm_maps_append(struct proc_mount_open *o, size_t *capacity,
                          uintptr_t addr, uintptr_t end, unsigned perms,
                          const struct guest_vma_info *v, const char *name) {
    char line[640];
    int n = snprintf(line, sizeof line, "%08lx-%08lx %c%c%c%c %08llx 00:00 0 ",
                     (unsigned long)addr, (unsigned long)end,
                     perms & ZX_VM_PERM_READ ? 'r' : '-',
                     perms & ZX_VM_PERM_WRITE ? 'w' : '-',
                     perms & ZX_VM_PERM_EXECUTE ? 'x' : '-', v->shared ? 's' : 'p',
                     (unsigned long long)(v->file ? v->offset : 0));
    if (n < 0 || (size_t)n >= sizeof line)
        return -75;
    if (name) {
        while (n < 73)
            line[n++] = ' ';
        size_t len = strlen(name);
        if (len >= sizeof line - n)
            return -75;
        memcpy(line + n, name, len);
        n += len;
    }
    line[n++] = '\n';
    if ((size_t)n > SIZE_MAX - o->maps_size)
        return -75;
    if (o->maps_size + n > *capacity) {
        if (*capacity > SIZE_MAX / 2)
            return -12;
        size_t next = *capacity ? *capacity * 2 : 4096;
        char *text = realloc(o->maps, next);
        if (!text)
            return -12;
        o->maps = text;
        *capacity = next;
    }
    memcpy(o->maps + o->maps_size, line, n);
    o->maps_size += n;
    return 0;
}

static int pm_maps_snapshot(struct proc_mount_open *o) {
    const zx_handle_t regions[] = {guest_code_region(0), guest_code_region(1),
                                   guest_code_region(2), guest_arena(), guest_low_arena()};
    zx_info_vmar_t areas[5] = {0};
    // snapshot_vmars preserves order within each disjoint VMAR. Traverse
    // them in address order while retaining the original labels in areas.
    unsigned order[5], used = 0;
    for (unsigned i = 0; i < 5; ++i) {
        if (!regions[i])
            continue;
        if (regions[i] == zx_vmar_root_self() ||
            zx_object_get_info(regions[i], ZX_INFO_VMAR, &areas[i], sizeof areas[i], NULL, NULL))
            return -5;
        unsigned j = used++;
        while (j && areas[order[j - 1]].base > areas[i].base) {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = i;
    }
    zx_handle_t ordered[5];
    for (unsigned i = 0; i < used; ++i)
        ordered[i] = regions[order[i]];
    struct snapshot_storage v __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t count, capacity = 0;
    // Avoid walking the supervisor's ROM and pager mappings. Keep just a
    // sizing hint across traversals, never the permissions or residency.
    static size_t hint = 1024;
    if (!snapshot_vmars(&v, &count, ordered, used, hint))
        hint = count >= 16384 - 64 ? 16384 : count + 64;
    else if (snapshot_maps(&v, &count))
        return -12;
    const struct file *image = regions[0] ? pm_public_image(exe_path) : NULL;
    const char *ld_name = "/system/lib/ld-musl-aarch64.so.1";
    const struct file *ld = regions[1] ? pm_public_image(ld_name) : NULL;
    if (regions[1] && !ld) {
        ld_name = "/lib/ld-musl-aarch64.so.1";
        ld = pm_public_image(ld_name);
    }
    for (size_t i = 0; i < count; ++i) {
        const zx_info_maps_t *m = &v.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || !m->size || m->size > UINTPTR_MAX - m->base)
            continue;
        unsigned area = 0;
        for (; area < 5; ++area) {
            const zx_info_vmar_t *a = &areas[area];
            if (m->base >= a->base && m->base - a->base < a->len &&
                m->size <= a->len - (m->base - a->base))
                break;
        }
        if (area == 5)
            continue;
        uintptr_t addr = m->base, limit = addr + m->size;
        while (addr < limit) {
            struct guest_vma_info info = {0};
            const char *name = NULL;
            char anon[128];
            if (area < 2) {
                const struct file *f = area ? ld : image;
                if (f) {
                    name = area ? ld_name : exe_path;
                    info.file = 1;
                    info.offset = pm_image_offset(f, addr - areas[area].base);
                }
            } else if (area == 2) {
                name = "[stack]";
            } else if (guest_vma_lookup(addr, &info)) {
                if (info.file) {
                    if (pm_public_image(info.name))
                        name = info.name;
                } else if (info.name && !strpbrk(info.name, "/\\\n\r\t[]")) {
                    int n = snprintf(anon, sizeof anon, "[%s:%s]",
                                     info.shared ? "anon_shmem" : "anon", info.name);
                    if (n >= 0 && (size_t)n < sizeof anon)
                        name = anon;
                }
            }
            if (area == 3 && !info.file && !name) {
                uintptr_t heap = areas[3].base + areas[3].len / 2;
                if (addr >= heap && addr - heap < guest_heap_bytes())
                    name = "[heap]";
            }
            uintptr_t end = info.end && info.end < limit ? info.end : limit;
            if (end <= addr)
                return -5;
            int rc = pm_maps_append(o, &capacity, addr, end, m->u.mapping.mmu_flags, &info, name);
            if (rc)
                return rc;
            addr = end;
        }
    }
    return 0;
}

static void pm_maps_reset(struct proc_mount_open *o) {
    free(o->maps);
    o->maps = NULL;
    o->maps_size = 0;
}

// Keep only formatted guest data across short reads and dup. A seek to
// zero starts a fresh traversal. Raw supervisor mappings never leave the gate.
static void pm_maps_read(struct pm_stream *s, struct proc_mount_open *o) {
    if (!s->left)
        return;
    if (!s->skip && o->maps)
        pm_maps_reset(o);
    if (!o->maps) {
        s->error = pm_maps_snapshot(o);
        if (s->error) {
            pm_maps_reset(o);
            return;
        }
    }
    if (o->maps)
        pm_emit(s, o->maps, o->maps_size);
}
