// QEMU ARM virt, modern virtio-mmio only. One in-flight request per queue.
// The launcher owns device resources, DMA memory and the read-only pager.
#include "device.h"
#include "ramfb.h"
#include <stdio.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/iommu.h>
#include <zircon/syscalls/resource.h>
#define LOG(...)                                                                                   \
    do {                                                                                           \
        char msg[180];                                                                             \
        snprintf(msg, sizeof msg, __VA_ARGS__);                                                    \
        zx_debug_write(msg, strlen(msg));                                                          \
    } while (0)
#define TRY(x)                                                                                     \
    do {                                                                                           \
        int ret = (x);                                                                             \
        if (ret) {                                                                                 \
            LOG("FL_DISK error=%d line=%d\n", ret, __LINE__);                                      \
            return ret;                                                                            \
        }                                                                                          \
    } while (0)
#define REG(off) regs[(off) / 4]
#define BARRIER() __asm__ volatile("dmb sy" ::: "memory")
struct descriptor {
    uint64_t addr;
    uint32_t len;
    uint16_t flags, next;
};
struct queue {
    struct descriptor desc[8];
    uint16_t flags, avail, ring[8], padding[2];
    uint16_t used_flags, used;
    uint32_t results[16];
    uint32_t align_header, type, reserved;
    uint64_t sector;
    uint8_t status;
    uint8_t data[CHUNK] __attribute__((aligned(512)));
};
_Static_assert(offsetof(struct queue, sector) == offsetof(struct queue, type) + 8,
               "virtio block header");
_Static_assert(offsetof(struct queue, used_flags) % 4 == 0, "used ring alignment");
static struct disk {
    volatile uint32_t *regs;
    volatile struct queue *q;
    uint64_t phys, size;
    zx_handle_t pin;
} devices[DISKS];
uint64_t disk_size(unsigned disk) { return disk < DISKS ? devices[disk].size : 0; }
static int setup(zx_handle_t bti, volatile uint32_t *regs, struct disk *disk) {
    REG(0x70) = 0;
    while (REG(0x70)) {
    }
    REG(0x70) = 3;
    REG(0x14) = 0;
    if (!(REG(0x10) & 32))
        return -1; // VIRTIO_BLK_F_RO is mandatory.
    REG(0x24) = 0;
    REG(0x20) = 32;
    REG(0x14) = 1;
    if (!(REG(0x10) & 1))
        return -1;
    REG(0x24) = 1;
    REG(0x20) = 1;
    REG(0x70) = 11;
    if (!(REG(0x70) & 8))
        return -1;
    REG(0x30) = 0;
    if (REG(0x34) < 8 || REG(0x44))
        return -1;
    REG(0x38) = 8;
    zx_handle_t vmo;
    size_t bytes = (sizeof(struct queue) + 4095) & ~4095UL;
    TRY(zx_vmo_create_contiguous(bti, bytes, 0, &vmo));
    uintptr_t addr;
    TRY(zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0, bytes,
                    &addr));
    TRY(zx_bti_pin(bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS, vmo, 0, bytes,
                   &disk->phys, 1, &disk->pin));
    disk->q = (void *)addr;
    disk->regs = regs;
    disk->size = (((uint64_t)REG(0x104) << 32) | REG(0x100)) * 512;
    uint64_t base = disk->phys;
    REG(0x80) = base;
    REG(0x84) = base >> 32;
    base = disk->phys + offsetof(struct queue, flags);
    REG(0x90) = base;
    REG(0x94) = base >> 32;
    base = disk->phys + offsetof(struct queue, used_flags);
    REG(0xa0) = base;
    REG(0xa4) = base >> 32;
    BARRIER();
    REG(0x44) = 1;
    REG(0x70) = 15;
    return 0;
}
#ifdef FL_PIXEL_TEST
#include <threads.h>
#include <stdatomic.h>
#include "gadget.inc"
_Atomic zx_handle_t fl_trace_writer;
#endif
#ifdef FL_CORE_LAUNCH
#include "input.inc"
#include "gadget.inc"
#include "net.inc"
// The pager takes the single startup handle before liblinux starts. Hand
// ownership to the core once the disk and GPU have their own BTIs.
static zx_handle_t core_system;
zx_handle_t fl_core_take_system(void) {
    zx_handle_t system = core_system;
    core_system = ZX_HANDLE_INVALID;
    return system;
}
#endif
#ifdef FL_TEE_PORT
// Borrow the existing MMIO window and IOMMU. Only the first call probes
// the optional port. Its absence cannot break disk or scanout startup.
static uintptr_t tee_mmio;
static zx_handle_t tee_iommu;
#endif
int disks_start(void) {
    zx_handle_t mmio = zx_take_startup_handle(PA_MMIO_RESOURCE);
    zx_handle_t system = zx_take_startup_handle(PA_SYSTEM_RESOURCE);
    zx_handle_t vmo, res, iommu, bti;
    uintptr_t addr;
    TRY(zx_vmo_create_physical(mmio, 0xa000000, 0x4000, &vmo));
    TRY(zx_vmo_set_cache_policy(vmo, ZX_CACHE_POLICY_UNCACHED_DEVICE));
    TRY(zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0, 0x4000,
                    &addr));
    TRY(zx_resource_create(system, ZX_RSRC_KIND_SYSTEM, ZX_RSRC_SYSTEM_IOMMU_BASE, 1, "iommu", 5,
                           &res));
    zx_iommu_desc_dummy_t desc = {0};
    TRY(zx_iommu_create(res, ZX_IOMMU_TYPE_DUMMY, &desc, sizeof desc, &iommu));
    TRY(zx_bti_create(iommu, 0, 1, &bti));
#ifndef FL_VIRTGPU
    TRY(display_start(mmio, bti));
#endif
    // Only the dedicated VirtIO display launcher takes ownership of the GPU.
    for (unsigned i = 0; i < 32; i++) {
        volatile uint32_t *regs = (void *)(addr + i * 512);
        if (REG(0) != 0x74726976 || REG(4) != 2 || REG(8) != 16 || REG(0x70))
            continue;
        REG(0x14) = 0;
        BARRIER();
        unsigned features = REG(0x10);
        LOG("FL_GPU slot=%u virgl=%u blob=%u context_init=%u capsets=%u\n",
            i, features & 1, (features >> 3) & 1, (features >> 4) & 1, REG(0x10c));
#ifdef FL_VIRTGPU
        extern int fl_virtgpu_start(volatile uint32_t *, zx_handle_t, uint32_t);
        zx_handle_t gpu_bti;
        TRY(zx_bti_create(iommu, 0, 2, &gpu_bti));
        TRY(fl_virtgpu_start(regs, gpu_bti, features));
        // Keep the BTI live until the GPU queue and scanout are unpinned.
        break;
#endif
    }
#ifdef FL_VIRTGPU
    if (!guest_fb)
        return -19;
#endif
    unsigned n = 0;
    for (int i = 31; i >= 0 && n < DISKS; i--) {
        volatile uint32_t *regs = (void *)(addr + i * 512);
        if (REG(0) != 0x74726976 || REG(8) != 2)
            continue;
        if (REG(4) != 2)
            return -1;
        TRY(setup(bti, regs, devices + n));
        LOG("FL_DISK id=%u slot=%d read-only bytes=%lu\n", n, i, devices[n].size);
        n++;
    }
#ifdef FL_PIXEL_TEST
    TRY(vg_start(addr, iommu));
#endif
#ifdef FL_CORE_LAUNCH
    core_system = system;
    if (input_start(addr, iommu) || vg_start(addr, iommu) || fl_vnet_start(addr, iommu)) {
        vg_stop();
        (void)input_stop();
        return -1;
    }
#endif
#ifdef FL_TEE_PORT
    if (n == DISKS) {
        tee_mmio = addr;
        tee_iommu = iommu;
    }
#endif
    return n == DISKS ? 0 : -1;
}
#ifndef FL_VIRTGPU
static
#endif
int disk_read_view(unsigned disk, uint64_t offset, const void **data, size_t count) {
    if (disk >= DISKS || !count || count > CHUNK || (offset | count) % 512 ||
        offset > disk_size(disk) || count > disk_size(disk) - offset)
        return -1;
    struct disk *d = devices + disk;
    volatile struct queue *q = d->q;
    volatile uint32_t *regs = d->regs;
    q->type = 0;
    q->sector = offset / 512;
    q->status = 255;
    q->desc[0] = (struct descriptor){d->phys + offsetof(struct queue, type), 16, 1, 1};
    q->desc[1] = (struct descriptor){d->phys + offsetof(struct queue, data), count, 3, 2};
    q->desc[2] = (struct descriptor){d->phys + offsetof(struct queue, status), 1, 2, 0};
    q->flags = 1;
    uint16_t index = q->avail;
    q->ring[index % 8] = 0;
    BARRIER();
    q->avail = (uint16_t)(index + 1);
    BARRIER();
    REG(0x50) = 0;
    zx_time_t until = zx_deadline_after(3000000000L);
    while (q->used == index)
        if (zx_clock_get_monotonic() > until)
            return -2;
    BARRIER();
    // This polling queue requests NO_INTERRUPT on every descriptor batch.
    // The used index, not InterruptStatus, establishes completion. Drain
    // unsolicited interrupts periodically on these immutable QEMU disks
    // instead of taking two additional MMIO exits for every pager read.
    if (!(index & 63) || q->status) {
        uint32_t pending = REG(0x60) & 3;
        if (pending)
            REG(0x64) = pending;
    }
    if (q->status || q->results[2 * (index % 8) + 1] != count + 1) {
        LOG("FL_DISK status=%u index=%u used=%u length=%u count=%zu at=%lu\n", q->status, index,
            q->used, q->results[2 * (index % 8) + 1], count, offset);
        return -3;
    }
    // The used ring barrier above precedes both the length check and
    // reads from the completed DMA buffer. Only the pager owns this queue.
    *data = (const void *)q->data;
    return 0;
}

int disk_read(unsigned disk, uint64_t offset, void *dst, size_t count) {
    const void *data;
    int rc = disk_read_view(disk, offset, &data, count);
    if (rc)
        return rc;
    memcpy(dst, data, count);
    return 0;
}

#ifdef FL_VIRTGPU
// Caller has detached the pager and joined its only queue producer.
int disks_stop(void) {
    int first = 0;
#ifdef FL_PIXEL_TEST
    first = vg_stop();
#endif
#ifdef FL_CORE_LAUNCH
    extern int fl_ethernet_stop(void);
    first = fl_ethernet_stop();
    if (!first)
        first = fl_vnet_stop();
    int rc = vg_stop();
    if (rc && !first)
        first = rc;
    rc = input_stop();
    if (rc && !first)
        first = rc;
#endif
    for (unsigned i = 0; i < DISKS; ++i) {
        volatile uint32_t *regs = devices[i].regs;
        if (!regs)
            continue;
        REG(0x70) = 0;
        BARRIER();
        zx_time_t deadline = zx_deadline_after(1000000000L);
        int timed_out = 0;
        while (REG(0x70))
            if (zx_clock_get_monotonic() >= deadline) {
                timed_out = 1;
                break;
            }
        if (timed_out) {
            // Device may still DMA into the queue: retain pin and mapping.
            LOG("FL_DISK reset timeout index=%u\n", i);
            if (!first)
                first = ZX_ERR_TIMED_OUT;
            continue;
        }
        if (devices[i].pin) {
            int rc = zx_pmt_unpin(devices[i].pin);
            if (rc) {
                if (!first)
                    first = rc;
                continue;
            }
            devices[i].pin = 0;
        }
        devices[i].regs = NULL;
        devices[i].q = NULL;
    }
    return first;
}
#endif

#ifdef FL_TEE_PORT
#include "tee-port.inc"
#endif
