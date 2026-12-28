#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <liblinux/rtc.h>
#include <string.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls/resource.h>
#include <liblinux/fl_port.h>
#include <liblinux/prmem.h>
#include <liblinux/ram.h>
#include <liblinux/modules.h>
#include <liblinux/thread.h>
#include <liblinux/ldk.h>
#include <liblinux/vfs.h>
#include <errno.h>
#include "../tee-sim/tee.h"

#include "core.h"
#ifdef FL_CORE_LAUNCH
#include "device.h"
// Owned exclusively by the launcher. Never transfer a resource to a guest.
#include "cpu-group.h"
#include <zircon/syscalls/profile.h>
static zx_handle_t stats_info;
unsigned guest_masks[CG_CPU_MASKS];
static void cpu_profiles(zx_handle_t resource) {
    unsigned n = zx_system_get_num_cpus();
    if (!n || n > CG_CPU_COUNT)
        return;
    for (unsigned i = 1; i < CG_CPU_MASKS; ++i) {
        unsigned mask = cg_profile_mask(n, i);
        if (!mask)
            continue;
        zx_profile_info_t p = {.flags = ZX_PROFILE_INFO_FLAG_CPU_MASK};
        p.cpu_affinity_mask.mask[0] = mask;
        if (zx_profile_create(resource, 0, &p, guest_masks + i)) {
            guest_masks[i] = 0;
            while (--i) {
                if (guest_masks[i])
                    zx_handle_close(guest_masks[i]);
                guest_masks[i] = 0;
            }
            break;
        }
    }
}
#include "proc-stats.inc"
uint64_t fl_core_free_bytes(void) {
    zx_info_kmem_stats_t k;
    if (!stats_info || zx_object_get_info(stats_info, ZX_INFO_KMEM_STATS, &k, sizeof k, NULL, NULL))
        return UINT64_MAX;
    return k.free_bytes;
}

int fl_core_mem_vmo_stats(uint64_t *vmo_bytes, uint64_t *reclaim_bytes) {
    zx_info_kmem_stats_t k;
    if (!stats_info || zx_object_get_info(stats_info, ZX_INFO_KMEM_STATS, &k, sizeof k, NULL, NULL))
        return -1;
    if (vmo_bytes)
        *vmo_bytes = k.vmo_bytes;
    if (reclaim_bytes)
        *reclaim_bytes = k.vmo_reclaim_total_bytes;
    return 0;
}

int fl_core_mem_reclaim_stats(uint64_t *free_bytes, uint64_t *reclaim_vmo_bytes) {
    zx_info_kmem_stats_t k;
    if (!stats_info || zx_object_get_info(stats_info, ZX_INFO_KMEM_STATS, &k, sizeof k, NULL, NULL))
        return -1;
    if (free_bytes)
        *free_bytes = k.free_bytes;
    if (reclaim_vmo_bytes)
        *reclaim_vmo_bytes = k.vmo_reclaim_total_bytes;
    return 0;
}

void fl_log_memory(unsigned tick) {
    zx_info_kmem_stats_t k;
    if (!stats_info || zx_object_get_info(stats_info, ZX_INFO_KMEM_STATS, &k, sizeof k, NULL, NULL))
        return;
    zx_info_kmem_stats_compression_t c;
    int cr = zx_object_get_info(stats_info, ZX_INFO_KMEM_STATS_COMPRESSION, &c, sizeof c, NULL, NULL);
    char summary[196];
    snprintf(summary, sizeof summary, "FL_CACHE t=%u oldest=%lu newest=%lu zram=%lu raw=%lu compressed=%lu rc=%d\n",
             tick, k.vmo_reclaim_oldest_bytes, k.vmo_reclaim_newest_bytes, k.zram_bytes,
             cr ? 0UL : c.uncompressed_storage_bytes, cr ? 0UL : c.compressed_storage_bytes, cr);
    zx_debug_write(summary, strlen(summary));
    zx_info_task_stats_t self;
    uint64_t launcher = UINT64_MAX;
    if (!zx_object_get_info(zx_process_self(), ZX_INFO_TASK_STATS, &self, sizeof self, NULL, NULL))
        launcher = self.mem_private_bytes;
    char line[440];
    snprintf(line, sizeof line, "FL_KMEM t=%u total=%lu free=%lu wired=%lu heap=%lu vmo=%lu reclaim=%lu mmu=%lu ipc=%lu other=%lu pager=%lu launcher=%lu rdis=%lu zram=%lu loaned=%lu\n",
             tick, k.total_bytes, k.free_bytes, k.wired_bytes, k.total_heap_bytes,
             k.vmo_bytes, k.vmo_reclaim_total_bytes, k.mmu_overhead_bytes, k.ipc_bytes, k.other_bytes,
             pager_committed_bytes(), launcher, k.vmo_reclaim_disabled_bytes, k.zram_bytes,
             k.free_loaned_bytes);
    zx_debug_write(line, strlen(line));
}
#endif
#ifndef FL_GUEST_BYTES
#define FL_GUEST_BYTES (640UL << 20)
#endif

static mtx_t descriptor_gate;
extern unsigned char fl_qemu_fdt[], fl_qemu_fdt_end[];

static int stage_qemu_fdt(void *core) {
    uintptr_t *slot = dlsym(core, "__fdt_pointer");
    int (*check)(const void *) = dlsym(core, "fdt_check_header");
    size_t size = (uintptr_t)fl_qemu_fdt_end - (uintptr_t)fl_qemu_fdt;
    if (!slot || *slot || !check || size < 40 || (uintptr_t)fl_qemu_fdt % 8)
        return -1;
    uint32_t length;
    memcpy(&length, fl_qemu_fdt + 4, sizeof length);
    if (__builtin_bswap32(length) != size || check(fl_qemu_fdt))
        return -1;
    // samples/ldk/libdh_linux.c publishes the virtual address before
    // start_kernel. setup_arch owns the scan and unflattening.
    *slot = (uintptr_t)fl_qemu_fdt;
    return 0;
}

int fl_core_boot(int start, int post, fl_file_dispatch dispatch, void **kernel) {
    // QEMU test profile matches HAD-W24 sys_prod/etc/param/hw_defaults.para.
#ifndef FL_IZ_LAUNCH
    if (fl_tee_sim_start())
        return 11;
#endif
    // Integrated kernel TEEK remains disconnected until ram0 is mounted.
    // The launcher binds the native provider before starting guest init.
    if (fl_ldk_bind_log_version("commercial"))
        return 10;
    const struct lnxbase_clocksource *clock = lnxbase_default_clocksource();
    if (!clock || !clock->read())
        return 1;
    // Guest layout for QEMU only: 128 MiB below 4 GiB for SWIOTLB and
    // 512 MiB of normal RAM. Host DMA addresses require a separate BTI.
    if (fl_supervisor_bind(0x1ffff) || fl_guest_ram_configure(0xf8000000ULL, FL_GUEST_BYTES))
        return 4;
#ifdef FL_CORE_LAUNCH
    extern zx_handle_t fl_core_take_system(void);
    zx_handle_t system = fl_core_take_system();
    if (!system)
        return 12;
#else
    zx_handle_t system = zx_take_startup_handle(PA_SYSTEM_RESOURCE);
#endif
#ifdef FL_FSCRYPT_RESTART
    extern int fl_test_devices(zx_handle_t);
    if (!system || fl_test_devices(system))
        return 14;
#endif
    zx_handle_t info;
    if (system) {
        zx_handle_t profiles;
        if (zx_resource_create(system, ZX_RSRC_KIND_SYSTEM, ZX_RSRC_SYSTEM_PROFILE_BASE,
                               1, "profiles", 8, &profiles))
            return 12;
        int profile_rc = fl_worker_profiles_init(profiles);
#ifdef FL_CORE_LAUNCH
        if (!profile_rc)
            cpu_profiles(profiles);
#endif
        zx_handle_close(profiles);
        if (profile_rc)
            return 12;
        int rc = zx_resource_create(system, ZX_RSRC_KIND_SYSTEM, ZX_RSRC_SYSTEM_INFO_BASE,
                                    1, "info", 4, &info);
#ifdef FL_CORE_LAUNCH
        extern void fl_hilog_init(zx_handle_t);
        fl_hilog_init(system);
#endif
        zx_handle_close(system);
        if (rc)
            return 8;
        rc = fl_cpu_stats_bind(info);
#ifdef FL_CORE_LAUNCH
        stats_info = info;
#else
        zx_handle_close(info);
#endif
        if (rc)
            return 8;
    }
    void *core = dlopen("liblinux.so", RTLD_NOW | RTLD_LOCAL);
    if (!core) {
        char msg[512];
        snprintf(msg, sizeof msg, "FL_CORE_LOAD failed: %s\n", dlerror());
        zx_debug_write(msg, strlen(msg));
        return 2;
    }
    if (fl_ldk_bss_bind(dlsym(core, "__bss_start"), dlsym(core, "__bss_stop")))
        return 9;
    if (stage_qemu_fdt(core)) {
        static const char error[] = "FL_CORE_LOAD failed: QEMU boot FDT\n";
        zx_debug_write(error, sizeof error - 1);
        return 7;
    }
    uintptr_t begin = (uintptr_t)dlsym(core, "__liblinux_modules_pool");
    uintptr_t end = (uintptr_t)dlsym(core, "__liblinux_modules_pool_end");
    uintptr_t ro = (uintptr_t)dlsym(core, "__start_ro_after_init");
    uintptr_t limit = (uintptr_t)dlsym(core, "__end_ro_after_init");
    if (!begin || end <= begin || !ro || limit <= ro || limit > begin ||
        fl_modules_stage((void *)begin, end - begin) ||
        fl_ro_after_init_bind((void *)ro, limit - ro)) {
        static const char error[] = "FL_CORE_LOAD failed: module or ro_after_init range\n";
        zx_debug_write(error, sizeof error - 1);
        return 5;
    }
    // Match samples/ldk/libdh_linux.c registration order. Earlier core
    // variants omit ldk_stat.o, so only require it when its API is present.
    void *(*stat_block)(void) = dlsym(core, "liblinux_get_ldk_stat_common");
    size_t (*stat_size)(void) = dlsym(core, "liblinux_get_ldk_stat_size");
    void (*registered)(void) = dlsym(core, "liblinux_set_ldk_stat_registered");
    if (stat_block || stat_size || registered) {
        if (!stat_block || !stat_size || !registered || fl_ldk_stat_bind(stat_block(), stat_size()))
            return 6;
        registered();
    }
    // Huawei arch/liblinux declares these as one-pointer prmem_pool wrappers.
    // Set them before any kernel initcall can allocate policy structures.
    void **policy = dlsym(core, "selinux_pool");
    void **state = dlsym(core, "selinux_prot_pool");
    if (!policy || !state || *policy || *state ||
        !(*policy = liblinux_pal_sel_seharmony_pool_init()) ||
        !(*state = liblinux_pal_sel_seharmony_prot_pool_init()))
        return 3;
    const char *msg = "FL_CORE_LOAD linked\n";
    zx_debug_write(msg, strlen(msg));
    if (start) {
        // Huawei separates early kernel setup from liblinux_do_initcalls().
        // Never run either phase as a side effect of the loader check.
        void (*init)(const char *) = dlsym(core, "liblinux_kernel_init");
        int (*setup)(void) = dlsym(core, "liblinux_actv_ctx_setup");
        if (mtx_init(&descriptor_gate, mtx_plain) != thrd_success ||
            fl_bind_vfs(dispatch, &descriptor_gate))
            return 19;
        if (!init || fl_cpu_context_bind(setup))
            return 14;
        // The QEMU FDT starts with logical CPU 0. Secondary workers must
        // wait for __cpu_up to install the IPI handler and open each CPU.
        unsigned long saved;
        if (liblinux_pal_thread_getaffinity(NULL, &saved))
            return 15;
        smp_cpus_done(1);
        if (liblinux_pal_thread_setaffinity(NULL, 1))
            return 15;
        msg = "FL_CORE_START entering liblinux_kernel_init\n";
        zx_debug_write(msg, strlen(msg));
#if defined(FL_CORE_LAUNCH) || defined(FL_EXT4_PROBE)
        // The QEMU DT supplies the kernel command line. Configure Huawei's
        // exported brd capacity (KiB) before the driver creates any disks.
        unsigned long *rd_size = dlsym(core, "rd_size");
        if (!rd_size || *rd_size != 8192)
            return 24;
        *rd_size = FL_VOLUME_BLOCKS * 4UL;
#endif
        init("earlycon loglevel=7");
        if (liblinux_pal_thread_setaffinity(NULL, saved))
            return 16;
        msg = "FL_CORE_START returned from liblinux_kernel_init\n";
        zx_debug_write(msg, strlen(msg));
        if (post) {
            void (*run)(void) = dlsym(core, "liblinux_do_initcalls");
            if (!run || liblinux_pal_thread_setaffinity(NULL, 1))
                return 17;
            msg = "FL_CORE_START entering liblinux_do_initcalls\n";
            zx_debug_write(msg, strlen(msg));
            run();
            if (liblinux_pal_thread_setaffinity(NULL, saved))
                return 18;
            msg = "FL_CORE_START returned from liblinux_do_initcalls\n";
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (kernel)
        *kernel = core;
    return 0;
}
