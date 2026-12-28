// SPDX-License-Identifier: GPL-2.0-only
// Derived from libflinux/fuchsia-extension/launcher.c. Test child only.
#include <elf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>
extern const unsigned char runner[], runner_end[], loader[], loader_end[];
#define TRY(x)                                                                                     \
    do {                                                                                           \
        int status_ = (x);                                                                         \
        if (status_) {                                                                             \
            printf("launch:%d rc=%d\n", __LINE__, status_);                                        \
            return status_;                                                                        \
        }                                                                                          \
    } while (0)
#define UP(n) (((n) + 4095UL) & ~4095UL)
#define CAN                                                                                        \
    (ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE | ZX_VM_CAN_MAP_EXECUTE | ZX_VM_CAN_MAP_SPECIFIC)
static int executable(const void *data, size_t len, zx_handle_t *v) {
    TRY(zx_vmo_create(len, 0, v));
    TRY(zx_vmo_write(*v, data, 0, len));
    TRY(zx_vmo_replace_as_executable(*v, ZX_HANDLE_INVALID, v));
    return 0;
}
// Only the matching Fuchsia SDK linker and kernel-supplied vDSO are accepted.
static int map_runtime(zx_handle_t root, zx_handle_t v, uintptr_t *base, uintptr_t *pc,
                       zx_handle_t *loaded) {
    Elf64_Ehdr eh;
    TRY(zx_vmo_read(v, &eh, 0, sizeof eh));
    zx_handle_t region;
    TRY(zx_vmar_allocate(root, CAN, 0, 2 << 20, &region, base));
    *pc = *base + eh.e_entry;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph;
        TRY(zx_vmo_read(v, &ph, eh.e_phoff + i * sizeof ph, sizeof ph));
        if (ph.p_type != PT_LOAD || !ph.p_memsz)
            continue;
        uintptr_t addr;
        size_t off = ph.p_offset;
        zx_handle_t src = v;
        unsigned flags = ZX_VM_SPECIFIC | ZX_VM_PERM_READ;
        if (ph.p_flags & PF_X)
            flags |= ZX_VM_PERM_EXECUTE;
        if (ph.p_flags & PF_W) {
            flags |= ZX_VM_PERM_WRITE;
            TRY(zx_vmo_create(ph.p_memsz, 0, &src));
            TRY(zx_vmo_write(src, loader + off, 0, ph.p_filesz));
            off = 0;
        }
        TRY(zx_vmar_map(region, flags, ph.p_vaddr, src, off, UP(ph.p_memsz), &addr));
        if (src != v)
            zx_handle_close(src);
    }
    if (loaded)
        *loaded = region;
    else
        zx_handle_close(region);
    return 0;
}

static int args(zx_handle_t ch, zx_handle_t *hs, unsigned *ids, unsigned n) {
    struct {
        struct zx_proc_args hdr;
        unsigned info[9];
        char name[8];
    } msg = {.hdr = {.protocol = ZX_PROCARGS_PROTOCOL,
                     .version = ZX_PROCARGS_VERSION,
                     .handle_info_off = sizeof(struct zx_proc_args),
                     .args_num = 1,
                     .args_off = offsetof(__typeof__(msg), name)},
             .name = "probe"};
    zx_handle_t copy[9];
    for (unsigned i = 0; i < n; i++) {
        msg.info[i] = ids[i];
        if (i >= 5)
            copy[i] = hs[i];
        else
            TRY(zx_handle_duplicate(hs[i], ZX_RIGHT_SAME_RIGHTS, &copy[i]));
    }
    return zx_channel_write(ch, 0, &msg, sizeof msg, copy, n);
}

// No job, disk, MMIO or boot filesystem capability crosses to the client.
#ifdef IZ_EMBEDDED
int iz_spawn(zx_handle_t endpoint,zx_handle_t other,zx_handle_t *proc,zx_handle_t source_vdso){
#else
int launch(zx_handle_t endpoint, zx_handle_t other, zx_handle_t *proc) {
#endif
    zx_handle_t root, thread, exe, ld, loaded, stack, ch, remote;
#ifdef IZ_EMBEDDED
    zx_handle_t vdso;
    TRY(zx_handle_duplicate(source_vdso,ZX_RIGHT_SAME_RIGHTS,&vdso));
    TRY(zx_process_create(zx_job_default(),"izirconee",9,0,proc,&root));
#else
    zx_handle_t vdso = zx_take_startup_handle(PA_HND(PA_VMO_VDSO, 1));
    TRY(zx_process_create(zx_job_default(), "iz-probe", 8, 0, proc, &root));
#endif
    TRY(zx_thread_create(*proc, "probe", 5, 0, &thread));
    TRY(executable(runner, runner_end - runner, &exe));
    TRY(executable(loader, loader_end - loader, &ld));
    uintptr_t base, entry, vdso_base, unused, sp;
    TRY(map_runtime(root, ld, &base, &entry, &loaded));
    TRY(map_runtime(root, vdso, &vdso_base, &unused, NULL));
    TRY(zx_vmo_create(1 << 20, 0, &stack));
    TRY(zx_vmar_map(root, ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, stack, 0, 1 << 20, &sp));
    TRY(zx_channel_create(0, &ch, &remote));
    zx_handle_t hs[9] = {*proc, root, thread, exe, loaded, endpoint, other};
    unsigned ids[9] = {PA_PROC_SELF,   PA_VMAR_ROOT, PA_THREAD_SELF, PA_VMO_EXECUTABLE,
                      PA_VMAR_LOADED, PA_USER0,     PA_USER1};
    TRY(args(ch, hs, ids, 5));
    hs[3] = vdso;
    ids[3] = PA_VMO_VDSO;
    hs[4] = stack;
    ids[4] = PA_VMO_STACK;
#ifdef IZ_START_SERVER
    // The disk owner alone receives these test VM resources.
    ids[7]=PA_SYSTEM_RESOURCE;
    ids[8]=PA_MMIO_RESOURCE;
    hs[7]=zx_take_startup_handle(ids[7]);
    hs[8]=zx_take_startup_handle(ids[8]);
    TRY(args(ch,hs,ids,9));
#else
    TRY(args(ch, hs, ids, 7));
#endif
    TRY(zx_process_start(*proc, thread, entry, sp + (1 << 20), remote, vdso_base));
    zx_handle_t owned[] = {root, thread, exe, ld, loaded, stack, ch, vdso};
    return zx_handle_close_many(owned, 8);
}
