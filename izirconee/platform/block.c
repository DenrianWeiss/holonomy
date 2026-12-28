// SPDX-License-Identifier: GPL-2.0-only
// Modern virtio-mmio, derived from libflinux/virtio-block/device.c.
// Only a dedicated, single disk test VM. The store serializes all I/O.
#include "tee_store.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <zircon/types.h>
enum { CHUNK = 4096, DISKS = 1 };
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
    zx_time_t reset_limit = zx_deadline_after(1000000000);
    while (REG(0x70)) {
        if (zx_clock_get_monotonic() > reset_limit)
            return -ETIMEDOUT;
    }
    REG(0x70) = 3;
    REG(0x14) = 0;
    if ((REG(0x10) & (32 | 512)) != 512)
        return -1; // VIRTIO_BLK_F_FLUSH required, reject read-only.
    REG(0x24) = 0;
    REG(0x20) = 512;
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
    zx_handle_close(vmo);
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
static int rd(void *, uint64_t, void *, size_t);
static int wr(void *, uint64_t, const void *, size_t);
static int flush(void *);
int iz_disk_start(struct tee_block *out) {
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
    volatile uint32_t *found = NULL;
    for (unsigned i = 0; i < 32; i++) {
        volatile uint32_t *regs = (void *)(addr + i * 512);
        if (REG(0) != 0x74726976 || REG(8) != 2)
            continue;
        if (REG(4) != 2 || found || REG(0x70))
            return -ENODEV;
        found = regs;
    }
    if (!found)
        return -ENODEV;
    TRY(setup(bti, found, devices));
    *out = (struct tee_block){devices, devices->size, rd, wr, flush};
    zx_handle_t handles[] = {mmio, system, vmo, res, iommu, bti};
    return zx_handle_close_many(handles, 6);
}
static int io(struct disk *d, unsigned type, uint64_t offset, void *data, size_t count) {
    if (!d->size || count > CHUNK || ((offset | count) % 512) || offset > d->size ||
        count > d->size - offset || (type != 4 && (!count || !data)))
        return -EINVAL;
    volatile struct queue *q = d->q;
    volatile uint32_t *regs = d->regs;
    if (type == 1)
        memcpy((void *)q->data, data, count);
    q->type = type;
    q->sector = offset / 512;
    q->status = 255;
    q->desc[0] =
        (struct descriptor){d->phys + offsetof(struct queue, type), 16, 1, type == 4 ? 2 : 1};
    q->desc[1] =
        (struct descriptor){d->phys + offsetof(struct queue, data), count, type ? 1 : 3, 2};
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
        if (zx_clock_get_monotonic() > until) {
            d->size = 0;
            return -ETIMEDOUT;
        }
    BARRIER();
    if (q->used != (uint16_t)(index + 1) || q->results[2 * (index % 8)] ||
        q->results[2 * (index % 8) + 1] != (type ? 1 : count + 1) || q->status)
        return -EIO;
    if (!type)
        memcpy(data, (const void *)q->data, count);
    return 0;
}
static int rd(void *d, uint64_t o, void *p, size_t n) { return io(d, 0, o, p, n); }
static int wr(void *d, uint64_t o, const void *p, size_t n) { return io(d, 1, o, (void *)p, n); }
static int flush(void *d) { return io(d, 4, 0, NULL, 0); }
int iz_disk_stop(void) {
    volatile uint32_t *regs = devices->regs;
    REG(0x70) = 0;
    zx_time_t until = zx_deadline_after(1000000000);
    while (REG(0x70))
        if (zx_clock_get_monotonic() > until)
            return -ETIMEDOUT;
    return zx_pmt_unpin(devices->pin);
}
