#include "../ipc/virgl.h"
#include "ramfb.h"
#include "guest-qos.h"
#include "pressure.h"
#include "volume-rpc.h"
#include "cpu-group.h"
#include <liblinux/thread.h>
#include <liblinux/kmsg-ring.h>
#if !defined(FL_CHILD) && !defined(FL_CORE_LAUNCH)
// Standalone board launchers may provide pre-created scheduler profiles.
// The integrated launcher and fork path always use the linked kernel PAL.
extern unsigned fl_board_sched_profile(unsigned slot) __attribute__((weak));
#endif
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
extern unsigned guest_qos_profiles[FL_QOS_PROFILES];
#endif
// userboot supplies next vDSO as PA_VMO_VDSO(1). Select it at child creation.
#include <elf.h>
#include <stdio.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>
#include "../ipc/input.h"
#include "prelink-fork.h"
#include "hilog-launch.inc"
// 21 accounts for the fork snapshot, VMARs, two channels and framebuffer.
// The initial process sends fewer handles, including its exclusive input socket.
enum { FL_STARTUP_CAP = 21 + 1 /* HiLog */ + FL_QOS_PROFILES + MC_LEVELS + CG_CPU_MASKS - 1 + FL_SCHED_PROFILES + 1 /* inet during init, guest_packages on fork */ + 2 /* kmsg */ };
_Static_assert(FL_QOS_HANDLE_BASE + FL_QOS_PROFILES <= VI_STARTUP &&
               VI_STARTUP + 1 <= MC_HANDLE_BASE && MC_HANDLE_BASE + MC_LEVELS <= CG_CPU_BASE,
               "non-overlapping PA_USER0 slots");
_Static_assert(FL_KMSG_VMO_SLOT > 50 && FL_KMSG_EVENT_SLOT == FL_KMSG_VMO_SLOT + 1,
               "dedicated PA_USER0 kmsg slots");
_Static_assert(FL_VTEST_SLOT > FL_KMSG_EVENT_SLOT && FL_VTEST_SLOT > FL_VOLUME_CONTROL_SLOT,
               "vtest must not alias a boot handle");
_Static_assert(FL_STARTUP_CAP <= ZX_CHANNEL_MAX_MSG_HANDLES, "startup handle capacity");
#ifndef FL_CHILD
#include "device.h"
#ifdef FL_CORE_LAUNCH
#include "guest.h"
extern int mount_guest_images(uint32_t bootfs, uint32_t volume);
#include "volume.h"
#ifdef FL_TEE_PORT
#include <errno.h>
#include "../tee-sim/store-wire.h"
#endif
extern int fl_core_images(zx_handle_t *channel, zx_handle_t *server);
extern int fl_inet_server_start(zx_handle_t *channel);

// Native filesystem entry points require the kernel initialization thread.
// Bound the observation window even while the installer keeps submitting I/O.
static int wait_with_volume(zx_handle_t proc, zx_handle_t server, zx_time_t deadline, unsigned tick) {
    zx_wait_item_t items[] = {
        {proc, ZX_PROCESS_TERMINATED, 0},
        {server, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, 0},
        {pager_audit_event(), ZX_USER_SIGNAL_0, 0},
    };
    static unsigned serve_errors;
    while (zx_clock_get_monotonic() < deadline) {
        items[0].pending = items[1].pending = 0;
        items[2].pending = 0;
        int rc = zx_object_wait_many(items, items[2].handle ? 3 : 2, deadline);
        if (rc || items[0].pending & ZX_PROCESS_TERMINATED)
            return rc;
        if (items[2].pending & ZX_USER_SIGNAL_0) {
            extern void package_audit(unsigned);
            zx_object_signal(items[2].handle, ZX_USER_SIGNAL_0, 0);
            package_audit(tick);
            if (!items[1].pending)
                continue;
        }
        if (!(items[1].pending & ZX_CHANNEL_READABLE))
            return zx_object_wait_one(proc, ZX_PROCESS_TERMINATED, deadline, NULL);
        rc = fl_volume_serve_one(server);
        if (rc == ZX_ERR_SHOULD_WAIT)
            continue;
        if (rc == ZX_ERR_PEER_CLOSED)
            return zx_object_wait_one(proc, ZX_PROCESS_TERMINATED, deadline, NULL);
        if (rc && ++serve_errors <= 8) {
            char line[80];
            int n = snprintf(line, sizeof line, "FL_VOL_SERVE status=%d\n", rc);
            if (n > 0)
                zx_debug_write(line, (size_t)n < sizeof line ? (size_t)n : sizeof line - 1);
        }
    }
    return ZX_ERR_TIMED_OUT;
}
#endif
extern const unsigned char runner[], runner_end[];
#endif
extern const unsigned char loader[], loader_end[];
#define LOG(...)                                                                                   \
    do {                                                                                           \
        char line[160];                                                                            \
        snprintf(line, sizeof line, __VA_ARGS__);                                                  \
        zx_debug_write(line, strlen(line));                                                        \
    } while (0)
#define TRY(expr)                                                                                  \
    do {                                                                                           \
        int rc = (expr);                                                                           \
        if (rc) {                                                                                  \
            LOG("FL_LAUNCH line=%d status=%d\n", __LINE__, rc);                                    \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
#if !defined(FL_CHILD) && defined(FL_OBSERVE)
#ifdef FL_IZ_LAUNCH
#include "iz-launch.inc"
#endif
#include "launcher-stop.inc"
#endif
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
#include "../virtio-block/package-shards.h"
#if defined(FL_CORE_LAUNCH) || (defined(FL_CORE_IMAGES) && defined(FL_CHILD))
extern zx_handle_t guest_packages[FL_PACKAGE_HANDLES];
// One transfer-only endpoint fits the startup message even with all CPU
// profiles. The queued handles are duplicates with no additional rights.
static int package_channel(zx_handle_t *out) {
    zx_handle_t tx, rx, copies[FL_PACKAGE_HANDLES];
    if (zx_channel_create(0, &tx, &rx))
        return -1;
    unsigned n = 0;
    while (n < FL_PACKAGE_HANDLES &&
           !zx_handle_duplicate(guest_packages[n], ZX_RIGHT_SAME_RIGHTS, &copies[n]))
        ++n;
    int rc = -1;
    if (n == FL_PACKAGE_HANDLES)
        rc = zx_channel_write(tx, 0, NULL, 0, copies, n);
    if (rc)
        zx_handle_close_many(copies, n);
    zx_handle_close(tx);
    if (rc)
        zx_handle_close(rx);
    else
        *out = rx;
    return rc;
}
#endif
static int send_args(zx_handle_t ch, const zx_handle_t *hs, const unsigned *ids, unsigned n) {
    struct {
        struct zx_proc_args hdr;
        unsigned info[FL_STARTUP_CAP];
        char name[8];
    } msg = {.hdr = {.protocol = ZX_PROCARGS_PROTOCOL,
                     .version = ZX_PROCARGS_VERSION,
                     .handle_info_off = sizeof(struct zx_proc_args),
                     .args_num = 1,
                     .args_off = offsetof(__typeof__(msg), name)},
             .name = "fl-init"};
    zx_handle_t copy[FL_STARTUP_CAP];
    if (n > sizeof copy / sizeof *copy)
        return 1;
    for (unsigned i = 0; i < n; i++) {
#if defined(FL_CORE_LAUNCH) || (defined(FL_CORE_IMAGES) && defined(FL_CHILD))
        if (ids[i] == PA_HND(PA_USER0, FL_PACKAGE_SLOT)) {
            if (!package_channel(&copy[i])) {
                msg.info[i] = ids[i];
                continue;
            }
            for (unsigned j = 0; j < i; ++j)
                if (copy[j] != hs[j])
                    zx_handle_close(copy[j]);
            return 1;
        }
#endif
        // Startup channels lack ZX_RIGHT_DUPLICATE. Transfer ownership once.
        if (
#ifdef FL_IZ_LAUNCH
            ids[i] == PA_HND(PA_USER0, IZ_HUB_SLOT) ||
#endif
            ids[i] == PA_HND(PA_USER0, FL_VTEST_SLOT) ||
            ids[i] == PA_HND(PA_USER0, FL_VOLUME_CONTROL_SLOT) ||
            ids[i] == PA_HND(PA_USER0, 50) || ids[i] == PA_HND(PA_USER2, 5) || ids[i] == PA_HND(PA_USER2, 6) ||
            ids[i] == PA_HND(PA_USER0, 4) || ids[i] == PA_HND(PA_USER0, VI_STARTUP))
            copy[i] = hs[i];
        else if (zx_handle_duplicate(hs[i], ZX_RIGHT_SAME_RIGHTS, &copy[i])) {
            // A partial duplication must not leak profiles on fork failure.
            // Keep the borrowed transfer-only endpoints owned by the caller.
            for (unsigned j = 0; j < i; ++j)
                if (copy[j] != hs[j])
                    zx_handle_close(copy[j]);
            return 1;
        }
        msg.info[i] = ids[i];
    }
    int rc = zx_channel_write(ch, 0, &msg, sizeof msg, copy, n);
    if (rc) {
        for (unsigned j = 0; j < n; ++j)
            if (copy[j] != hs[j])
                zx_handle_close(copy[j]);
        return 1;
    }
    return 0;
}
#ifdef FL_CHILD
int launch_fork(zx_handle_t exe, zx_handle_t vdso, zx_handle_t snapshot, zx_handle_t hub,
                zx_handle_t sharing, zx_handle_t *child)
#else
int main(void)
#endif
{
    zx_handle_t proc, root, thread, stack, ld, ch, remote, loaded;
#ifndef FL_CHILD
    zx_handle_t guest_volume;
    TRY(pager_start(&guest_volume));
#ifdef FL_TEE_STORE_PROBE
    extern int store_issue(unsigned, const uint32_t *, uint8_t *);
    const uint32_t probe[3] = {UINT32_MAX, UINT32_MAX, 0};
    int check = store_issue(FL_STORE_PROBE, probe, NULL);
    if (check && check != -EEXIST) {
        LOG("FL_TEE_STORE failed rc=%d\n", check);
        return 1;
    }
    // Exercise a header and multi-descriptor payload on the same stream.
    extern int store_issue_object(unsigned, uint32_t, const void *, size_t, void *, size_t *);
    static const char id[] = "fl-smoke-fragments";
    uint8_t pattern[257], restored[257];
    for (size_t i = 0; i < sizeof pattern; ++i)
        pattern[i] = (uint8_t)(i * 37 + 3);
    size_t len = sizeof pattern;
    int obj = store_issue_object(FL_STORE_OBJECT_CREATE, FL_STORE_DOMAIN_DEVICE,
                                 id, sizeof id - 1, pattern, &len);
    if (obj != check) {
        LOG("FL_TEE_STORE object create rc=%d\n", obj);
        return 1;
    }
    len = sizeof restored;
    obj = store_issue_object(FL_STORE_OBJECT_LOAD, FL_STORE_DOMAIN_DEVICE,
                             id, sizeof id - 1, restored, &len);
    if (obj || len != sizeof pattern || memcmp(pattern, restored, sizeof pattern)) {
        LOG("FL_TEE_STORE object read rc=%d\n", obj);
        return 1;
    }
    LOG("FL_TEE_STORE probe=%s\n", check ? "reopened" : "created");
#endif
    zx_handle_t guest_bootfs = zx_take_startup_handle(PA_VMO_BOOTFS);
#ifdef FL_CORE_LAUNCH
    zx_handle_t images, volume_server, inet_ctrl = 0;
    TRY(mount_guest_images(guest_bootfs, guest_volume));
    switch_root();
    TRY(fl_core_images(&images, &volume_server));
    extern void fl_bundle_pressure_bind(zx_handle_t server);
    fl_bundle_pressure_bind(volume_server);
    zx_handle_t volume_control = 0;
    TRY(fl_volume_control_start(&volume_control));
    {
        int brc = fl_volume_bulk_start(volume_server);
        if (brc)
            LOG("FL_VOL_BULK start rc=%d\n", brc);
    }
    int irc = fl_inet_server_start(&inet_ctrl);
    if (irc)
        LOG("FL_INET_SERVER start failed rc=%d\n", irc);
#endif
    zx_handle_t exe;
    zx_handle_t snapshot = ZX_HANDLE_INVALID, hub = 0, sharing = 0;
    zx_handle_t vdso = zx_take_startup_handle(PA_HND(PA_VMO_VDSO, 1));
#ifdef FL_IZ_LAUNCH
    zx_handle_t iz_broker;
    TRY(iz_launch(vdso,&iz_broker));
#endif
    TRY(executable(runner, runner_end - runner, &exe));
#endif
#ifdef FL_CHILD
    extern zx_handle_t guest_bootfs, guest_volume;
#endif
    zx_handle_t job = zx_job_default();
#if defined(FL_OBSERVE) && !defined(FL_CHILD)
    // Keep the pager alive until all observed processes have stopped.
    TRY(zx_job_create(zx_job_default(), 0, &job));
#endif
    TRY(zx_process_create(job, "fl-init", 7, 0, &proc, &root));
    zx_handle_t regions[FL_FORK_REGIONS] = {0};
    if (snapshot) {
        zx_info_vmar_t areas[FL_FORK_REGIONS], root_info;
        TRY(zx_vmo_read(snapshot, areas, 0, sizeof areas));
        TRY(zx_object_get_info(root, ZX_INFO_VMAR, &root_info, sizeof root_info, NULL, NULL));
        for (unsigned i = 0; i < FL_FORK_REGIONS; i++) {
            if (i >= 4 && !areas[i].len)
                continue;
            uintptr_t addr;
            int status = zx_vmar_allocate(root, CAN | ZX_VM_SPECIFIC, areas[i].base - root_info.base,
                                          areas[i].len, &regions[i], &addr);
            if (status && i < FL_FORK_MAPPED)
                TRY(status);
            // A guard failure can use the ordinary exec-time allocator.
            if (status)
                regions[i] = ZX_HANDLE_INVALID;
        }
    }
    TRY(zx_thread_create(proc, "init", 4, 0, &thread));
    TRY(executable(loader, loader_end - loader, &ld));
    uintptr_t base, entry, vdso_base, unused, sp;
    TRY(map_runtime(root, ld, &base, &entry, &loaded));
    TRY(map_runtime(root, vdso, &vdso_base, &unused, NULL));
    TRY(zx_vmo_create(1 << 20, 0, &stack));
    TRY(zx_vmar_map(root, ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, stack, 0, 1 << 20, &sp));
    TRY(zx_channel_create(0, &ch, &remote));
    zx_handle_t hs[FL_STARTUP_CAP] = {proc,
                        root,
                        thread,
                        exe,
                        stack,
                        job,
                        exe,
                        vdso,
                        guest_bootfs,
                        guest_volume,
                        snapshot,
                        0,
                        0,
                        0,
                        0,
                        hub,
                        sharing,
                        0, 0};
    unsigned ids[FL_STARTUP_CAP] = {PA_PROC_SELF,
                      PA_VMAR_ROOT,
                      PA_THREAD_SELF,
                      PA_VMO_EXECUTABLE,
                      PA_VMO_STACK,
                      PA_JOB_DEFAULT,
                      PA_USER0,
                      PA_USER1,
                      PA_HND(PA_USER0, 1),
                      PA_HND(PA_USER0, 2),
                      PA_USER2,
                      0,
                      0,
                      0,
                      0,
                      PA_HND(PA_USER2, 5),
                      PA_HND(PA_USER2, 6),
                      0, 0};
    hs[4] = loaded;
    ids[4] = PA_VMAR_LOADED;
    TRY(send_args(ch, hs, ids, 5));
    hs[4] = stack;
    ids[4] = PA_VMO_STACK;
    hs[3] = vdso;
    ids[3] = PA_VMO_VDSO;
    for (unsigned i = 0; i < 4; i++) {
        hs[11 + i] = regions[i];
        ids[11 + i] = PA_HND(PA_USER2, i + 1);
    }
    unsigned count = snapshot ? 17 : 10;
    if (regions[4]) {
        hs[count] = regions[4];
        ids[count++] = PA_HND(PA_USER2, 7);
    }
    for (unsigned i = FL_FORK_RELRO; i < FL_FORK_REGIONS; ++i)
        if (regions[i]) {
            hs[count] = regions[i];
            ids[count++] = PA_HND(PA_USER2, FL_FIRST_GUARD_HANDLE + i - FL_FORK_RELRO);
        }
    if (guest_fb) {
        hs[count] = guest_fb;
        ids[count++] = PA_HND(PA_USER0, 3);
    }
#if defined(FL_CORE_LAUNCH) && !defined(FL_CHILD)
#ifdef FL_IZ_LAUNCH
    hs[count]=iz_broker;
    ids[count++]=PA_HND(PA_USER0,IZ_HUB_SLOT);
#endif
    hs[count] = volume_control;
    ids[count++] = PA_HND(PA_USER0, FL_VOLUME_CONTROL_SLOT);
    hs[count] = images;
    ids[count++] = PA_HND(PA_USER0, 4);
    extern zx_handle_t fl_gadget_endpoint(unsigned);
    for (unsigned i = 0; i < 2; ++i) {
        zx_handle_t stream = fl_gadget_endpoint(i);
        if (stream) {
            hs[count] = stream;
            ids[count++] = PA_HND(PA_USER0, 48 + i);
        }
    }
    // Pack the renderer sockets into one bootstrap channel. The process
    // startup message already reserves the Zircon maximum of 64 handles.
    zx_handle_t streams[FL_VTEST_SESSIONS];
    unsigned nstreams = 0;
    for (unsigned i = 0; i < FL_VTEST_SESSIONS; ++i) {
        zx_handle_t renderer = fl_gadget_endpoint(fl_renderer_endpoint(i));
        if (!renderer) break;
        int status = zx_handle_duplicate(renderer, ZX_RIGHT_SAME_RIGHTS, &streams[nstreams]);
        if (status) {
            while (nstreams) zx_handle_close(streams[--nstreams]);
            return status;
        }
        ++nstreams;
    }
    if (nstreams) {
        zx_handle_t tx, rx;
        int status = zx_channel_create(0, &tx, &rx);
        if (status) {
            while (nstreams) zx_handle_close(streams[--nstreams]);
            return status;
        }
        status = zx_channel_write(tx, 0, NULL, 0, streams, nstreams);
        zx_handle_close(tx);
        if (status) {
            zx_handle_close(rx);
            return status;
        }
        hs[count] = rx;
        ids[count++] = PA_HND(PA_USER0, FL_VTEST_SLOT);
    }
    extern zx_handle_t fl_take_input(void);
    zx_handle_t input = fl_take_input();
    if (input) {
        hs[count] = input;
        ids[count++] = PA_HND(PA_USER0, VI_STARTUP);
    }
    if (inet_ctrl) {
        hs[count] = inet_ctrl;
        ids[count++] = PA_HND(PA_USER0, 50);
    }
#endif
#if (defined(FL_CORE_LAUNCH) && !defined(FL_CHILD)) || (defined(FL_CORE_IMAGES) && defined(FL_CHILD))
    if (guest_packages[0]) {
        hs[count] = guest_packages[0];
        ids[count++] = PA_HND(PA_USER0, FL_PACKAGE_SLOT);
    }
    // Retain root-job authority in the launcher. Only duplicate read-only
    // system event handles into supervisors, never a resource or root job.
#ifdef FL_CHILD
    extern zx_handle_t guest_pressure[MC_LEVELS];
#else
    static const unsigned event_kind[MC_LEVELS] = {
        ZX_SYSTEM_EVENT_MEMORY_PRESSURE_NORMAL, ZX_SYSTEM_EVENT_MEMORY_PRESSURE_WARNING,
        ZX_SYSTEM_EVENT_MEMORY_PRESSURE_CRITICAL, ZX_SYSTEM_EVENT_IMMINENT_OUT_OF_MEMORY,
        ZX_SYSTEM_EVENT_OUT_OF_MEMORY
    };
    zx_handle_t guest_pressure[MC_LEVELS] = {0};
    for (unsigned i = 0; i < MC_LEVELS; ++i) {
        int rc = zx_system_get_event(zx_job_default(), event_kind[i], guest_pressure + i);
        if (rc) {
            guest_pressure[i] = 0;
            LOG("FL_PRESSURE kind=%u rc=%d\n", event_kind[i], rc);
        }
    }
#endif
    for (unsigned i = 0; i < MC_LEVELS; ++i)
        if (guest_pressure[i]) {
            hs[count] = guest_pressure[i];
            ids[count++] = PA_HND(PA_USER0, MC_HANDLE_BASE + i);
        }
    extern unsigned guest_masks[CG_CPU_MASKS];
    for (unsigned i = 1; i < CG_CPU_MASKS; ++i)
        if (guest_masks[i]) {
            hs[count] = guest_masks[i];
            ids[count++] = PA_HND(PA_USER0, CG_CPU_BASE + i);
        }
    for (unsigned i = 0; i < FL_QOS_PROFILES; ++i) {
#ifdef FL_CHILD
        hs[count] = guest_qos_profiles[i];
#else
        hs[count] = fl_worker_normal_profile(i);
#endif
        if (!hs[count])
            return 1;
        ids[count++] = PA_HND(PA_USER0, FL_QOS_HANDLE_BASE + i);
    }
#endif
    for (unsigned i = 0; i < FL_SCHED_PROFILES; ++i) {
#if defined(FL_CHILD) || defined(FL_CORE_LAUNCH)
        unsigned profile = fl_sched_profile_slot_handle(i);
#else
        unsigned profile = fl_board_sched_profile ? fl_board_sched_profile(i) : 0;
#endif
        if (profile) {
            hs[count] = profile;
            ids[count++] = PA_HND(PA_USER0, FL_SCHED_PROFILE_HANDLE_BASE + i);
        }
    }
    zx_handle_t kmsg_vmo = 0, kmsg_event = 0;
#ifdef FL_CHILD
    extern zx_handle_t fl_kmsg_vmo_handle, fl_kmsg_event_handle;
    kmsg_vmo = fl_kmsg_vmo_handle;
    kmsg_event = fl_kmsg_event_handle;
#else
    extern int fl_kmsg_ring_export(zx_handle_t *, zx_handle_t *) __attribute__((weak));
    if (fl_kmsg_ring_export &&
        (fl_kmsg_ring_export(&kmsg_vmo, &kmsg_event) || !kmsg_vmo || !kmsg_event)) {
        if (kmsg_vmo)
            zx_handle_close(kmsg_vmo);
        if (kmsg_event)
            zx_handle_close(kmsg_event);
        kmsg_vmo = kmsg_event = 0;
    }
#endif
    if (kmsg_vmo && kmsg_event && count + 2 <= FL_STARTUP_CAP) {
        hs[count] = kmsg_vmo;
        ids[count++] = PA_HND(PA_USER0, FL_KMSG_VMO_SLOT);
        hs[count] = kmsg_event;
        ids[count++] = PA_HND(PA_USER0, FL_KMSG_EVENT_SLOT);
    }
    fl_hilog_launch(hs, ids, &count);
    int kmsg_send_rc = send_args(ch, hs, ids, count);
#ifndef FL_CHILD
    if (kmsg_vmo)
        zx_handle_close(kmsg_vmo);
    if (kmsg_event)
        zx_handle_close(kmsg_event);
#endif
    TRY(kmsg_send_rc);
#if defined(FL_CORE_LAUNCH) && !defined(FL_CHILD)

    for (unsigned i = 0; i < MC_LEVELS; ++i)
        if (guest_pressure[i])
            zx_handle_close(guest_pressure[i]);
    for (unsigned i = 1; i < CG_CPU_MASKS; ++i)
        if (guest_masks[i]) {
            zx_handle_close(guest_masks[i]);
            guest_masks[i] = 0;
        }
#endif
    if (snapshot)
        for (int i = 0; i < FL_FORK_REGIONS; i++)
            if (regions[i])
                zx_handle_close(regions[i]);
    TRY(zx_process_start(proc, thread, entry, sp + (1 << 20), remote, vdso_base));
#ifdef FL_CHILD
    *child = proc;
    zx_handle_close(ch);
    zx_handle_close(root);
    zx_handle_close(thread);
    zx_handle_close(ld);
    zx_handle_close(loaded);
    zx_handle_close(stack);
    return 0;
#else
#ifdef FL_OBSERVE
    zx_time_t deadline = zx_deadline_after(FL_OBSERVE * 1000000000L);
#ifdef FL_CORE_LAUNCH
    // Sample against the launcher's deadline, independently of PID 1's
    // guest gate. Continue servicing requests between samples.
    extern void fl_log_memory(unsigned);
    int status = ZX_ERR_TIMED_OUT;
    for (unsigned t = 0; t < FL_OBSERVE && status == ZX_ERR_TIMED_OUT; t += 6) {
        extern void package_audit(unsigned);
        package_audit(t);
        pager_age(t);
        if (t % 30 == 0 || t == FL_OBSERVE - 6)
            fl_log_memory(t);
        if (t == FL_OBSERVE - 6)
            LOG("FL_CAPTURE t=%u remaining=6\n", t);
        status = wait_with_volume(proc, volume_server, deadline - (FL_OBSERVE - t - 6) * 1000000000L, t);
    }
    fl_volume_bulk_stop();
    TRY(fl_volume_control_stop());
    zx_handle_close(volume_server);
#else
    int status = zx_object_wait_one(proc, ZX_PROCESS_TERMINATED, deadline, NULL);
#endif
    // PID 1 can also exit before the deadline, leaving descendants.
    // Always wait for the job before releasing its volumes and devices.
    TRY(zx_task_kill(job));
    TRY(zx_object_wait_one(job, ZX_JOB_TERMINATED, zx_deadline_after(30000000000L), NULL));
#ifdef FL_IZ_LAUNCH
    int iz_status=iz_shutdown();
#endif
    TRY(stop_guest_resources());
#ifdef FL_IZ_LAUNCH
    TRY(iz_status);
#endif
    if (status == ZX_ERR_TIMED_OUT) {
        LOG("FL_WINDOW pid1 still running at %ds\n", FL_OBSERVE);
        return 0;
    }
    if (status)
        return 1;
#else
    TRY(zx_object_wait_one(proc, ZX_PROCESS_TERMINATED, ZX_TIME_INFINITE, NULL));
#endif
    zx_info_process_t info;
    TRY(zx_object_get_info(proc, ZX_INFO_PROCESS, &info, sizeof info, NULL, NULL));
    LOG("FL_CHILD status=%ld\n", info.return_code);
    return info.return_code != 0;
#endif
}
