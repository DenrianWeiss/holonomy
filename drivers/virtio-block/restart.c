// SPDX-License-Identifier: GPL-2.0-only
// Isolated QEMU fscrypt restart probe. No production disks or pager.
// One launcher thread owns all requests and both devices.
#if !defined(FL_FSCRYPT_RESTART) || defined(FL_CORE_LAUNCH)
#error "restart.c is only for the isolated fscrypt restart probe"
#endif
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/iommu.h>
#include <zircon/syscalls/resource.h>

#define REG(off) regs[(off) / 4]
#define BARRIER() __asm__ volatile("dmb sy" ::: "memory")
struct descriptor {
    uint64_t addr;
    uint32_t len;
    uint16_t flags, next;
};
static uintptr_t tee_mmio;
static zx_handle_t tee_iommu;
#include "tee-port.inc"

enum {
    MMIO_SIZE = 0x4000, BLOCK = 4096, BLOCKS = 8192, SECTORS = BLOCK / 512,
    RING = 8, REQUEST_READ = 0, REQUEST_WRITE = 1, REQUEST_FLUSH = 4,
    REQUEST_ID = 8, ID_BYTES = 20, F_RO = 1u << 5, F_FLUSH = 1u << 9,
    NEXT = 1, DEVICE_WRITES = 2,
};
static const char serial[] = "fl-fscrypt-test";
struct restart_queue {
    struct descriptor desc[RING];
    uint16_t flags, avail, ring[RING], pad[2];
    uint16_t used_flags, used;
    struct { uint32_t id, len; } result[RING];
    struct { uint32_t type, reserved; uint64_t sector; } header;
    uint8_t status;
    _Alignas(BLOCK) uint8_t data[BLOCK];
};
_Static_assert(offsetof(struct restart_queue, used_flags) % 4 == 0 &&
               sizeof(struct restart_queue) == 2 * BLOCK &&
               sizeof(((struct restart_queue *)0)->header) == 16, "virtio-blk ring layout");
static struct {
    volatile uint32_t *regs;
    volatile struct restart_queue *q;
    zx_paddr_t phys;
    zx_handle_t bti, pin;
    int ready;
} disk;

static int disk_stop(void) {
    disk.ready = 0;
    if (disk.regs) {
        int rc = tee_reset(disk.regs, zx_deadline_after(1000000000L));
        if (rc)
            return rc; // Keep mappings and pins while DMA may still be live.
        disk.regs = NULL;
    }
    if (disk.q)
        tee_wipe((volatile unsigned char *)disk.q, sizeof *disk.q);
    if (disk.pin) {
        int rc = zx_pmt_unpin(disk.pin);
        disk.pin = ZX_HANDLE_INVALID;
        if (rc)
            return rc;
    }
    if (disk.q) {
        int rc = zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)disk.q, sizeof *disk.q);
        if (rc)
            return rc;
        disk.q = NULL;
    }
    if (disk.bti) {
        int rc = zx_handle_close(disk.bti);
        disk.bti = ZX_HANDLE_INVALID;
        return rc;
    }
    return 0;
}

int fl_test_stop(void) {
    int rc = disk_stop();
    int port_rc = tee_port_stop();
    if (rc || port_rc)
        return rc ? rc : port_rc;
    if (tee_mmio) {
        rc = zx_vmar_unmap(zx_vmar_root_self(), tee_mmio, MMIO_SIZE);
        if (rc)
            return rc;
        tee_mmio = 0;
    }
    if (tee_iommu) {
        rc = zx_handle_close(tee_iommu);
        tee_iommu = ZX_HANDLE_INVALID;
    }
    return rc;
}

// No next request is posted unless the previous completion was validated.
// FLUSH has only a header and a writable status, never a data descriptor.
static int submit(unsigned type, uint64_t block) {
    volatile struct restart_queue *q = disk.q;
    volatile uint32_t *regs = disk.regs;
    unsigned bytes = type == REQUEST_ID ? ID_BYTES : type == REQUEST_FLUSH ? 0 : BLOCK;
    int incoming = type == REQUEST_ID || type == REQUEST_READ;
    uint16_t seq = q->avail;
    unsigned slot = seq % RING;
    if (q->used != seq || REG(0x70) != 15)
        return ZX_ERR_BAD_STATE;
    q->header.type = type;
    q->header.reserved = 0;
    q->header.sector = block * SECTORS;
    q->status = 0xff;
    q->desc[0] = (struct descriptor){disk.phys + offsetof(struct restart_queue, header),
                                    sizeof q->header, NEXT, bytes ? 1 : 2};
    q->desc[1] = (struct descriptor){disk.phys + offsetof(struct restart_queue, data),
                                    bytes, NEXT | (incoming ? DEVICE_WRITES : 0), 2};
    q->desc[2] = (struct descriptor){disk.phys + offsetof(struct restart_queue, status),
                                    1, DEVICE_WRITES, 0};
    q->ring[slot] = 0;
    BARRIER();
    q->avail = (uint16_t)(seq + 1);
    BARRIER();
    REG(0x50) = 0;
    zx_time_t until = zx_deadline_after(3000000000L);
    while (q->used == seq) {
        if (zx_clock_get_monotonic() >= until)
            return ZX_ERR_TIMED_OUT;
    }
    BARRIER();
    REG(0x64) = REG(0x60);
    if (REG(0x70) != 15 || q->used != (uint16_t)(seq + 1) || q->result[slot].id)
        return ZX_ERR_IO_DATA_INTEGRITY;
    if (q->status)
        return q->status == 2 ? ZX_ERR_NOT_SUPPORTED : ZX_ERR_IO;
    unsigned used = q->result[slot].len;
    if (type == REQUEST_ID)
        return used >= sizeof serial + 1 && used <= ID_BYTES + 1 ? 0 : ZX_ERR_IO_DATA_INTEGRITY;
    return used == 1 + (incoming ? bytes : 0) ? 0 : ZX_ERR_IO_DATA_INTEGRITY;
}

static int start_disk(volatile uint32_t *regs) {
    disk.regs = regs;
    int rc = tee_reset(regs, zx_deadline_after(1000000000L));
    if (rc)
        return rc;
    REG(0x70) = 1;
    REG(0x70) = 3;
    REG(0x14) = 0;
    BARRIER();
    if ((REG(0x10) & (F_RO | F_FLUSH)) != F_FLUSH)
        return ZX_ERR_NOT_SUPPORTED;
    REG(0x24) = 0;
    REG(0x20) = F_FLUSH;
    REG(0x14) = 1;
    BARRIER();
    if (!(REG(0x10) & 1))
        return ZX_ERR_NOT_SUPPORTED;
    REG(0x24) = 1;
    REG(0x20) = 1;
    REG(0x70) = 11;
    BARRIER();
    if (REG(0x70) != 11)
        return ZX_ERR_NOT_SUPPORTED;
    unsigned generation = REG(0xfc);
    if (REG(0x100) != BLOCKS * SECTORS || REG(0x104) || generation != REG(0xfc))
        return ZX_ERR_OUT_OF_RANGE;
    REG(0x30) = 0;
    BARRIER();
    if (REG(0x34) < RING || REG(0x44))
        return ZX_ERR_BAD_STATE;
    rc = zx_bti_create(tee_iommu, 0, 1, &disk.bti);
    if (rc)
        return rc;
    zx_handle_t vmo;
    rc = zx_vmo_create_contiguous(disk.bti, sizeof *disk.q, 0, &vmo);
    if (rc)
        return rc;
    uintptr_t addr;
    rc = zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                     0, vmo, 0, sizeof *disk.q, &addr);
    if (!rc) {
        disk.q = (void *)addr;
        memset((void *)addr, 0, sizeof *disk.q);
        rc = zx_bti_pin(disk.bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS,
                        vmo, 0, sizeof *disk.q, &disk.phys, 1, &disk.pin);
    }
    zx_handle_close(vmo);
    if (rc)
        return rc;
    disk.q->flags = 1;
    uint64_t avail = disk.phys + offsetof(struct restart_queue, flags);
    uint64_t used = disk.phys + offsetof(struct restart_queue, used_flags);
    REG(0x38) = RING;
    REG(0x80) = disk.phys;
    REG(0x84) = disk.phys >> 32;
    REG(0x90) = avail;
    REG(0x94) = avail >> 32;
    REG(0xa0) = used;
    REG(0xa4) = used >> 32;
    BARRIER();
    REG(0x44) = 1;
    BARRIER();
    if (!REG(0x44))
        return ZX_ERR_BAD_STATE;
    REG(0x70) = 15;
    BARRIER();
    rc = submit(REQUEST_ID, 0);
    if (rc)
        return rc;
    if (memcmp((const void *)disk.q->data, serial, sizeof serial))
        return ZX_ERR_ACCESS_DENIED;
    disk.ready = 1;
    return 0;
}

static int open_devices(zx_handle_t system) {
    zx_handle_t mmio = zx_take_startup_handle(PA_MMIO_RESOURCE);
    if (!mmio)
        return ZX_ERR_BAD_HANDLE;
    zx_handle_t vmo;
    int rc = zx_vmo_create_physical(mmio, 0xa000000, MMIO_SIZE, &vmo);
    zx_handle_close(mmio);
    if (rc)
        return rc;
    rc = zx_vmo_set_cache_policy(vmo, ZX_CACHE_POLICY_UNCACHED_DEVICE);
    if (!rc)
        rc = zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                         0, vmo, 0, MMIO_SIZE, &tee_mmio);
    zx_handle_close(vmo);
    if (rc)
        return rc;
    volatile uint32_t *candidate = NULL;
    unsigned ports = 0;
    for (unsigned i = 0; i < 32; ++i) {
        volatile uint32_t *regs = (void *)(tee_mmio + i * 512);
        if (REG(0) != 0x74726976 || (REG(8) != 2 && REG(8) != 3))
            continue;
        if (REG(4) != 2 || REG(0x70))
            return ZX_ERR_BAD_STATE;
        if (REG(8) == 3)
            ++ports;
        else if (candidate)
            return ZX_ERR_BAD_STATE;
        else
            candidate = regs;
    }
    if (!candidate || ports != 1)
        return ZX_ERR_IO_NOT_PRESENT;
    zx_handle_t resource;
    rc = zx_resource_create(system, ZX_RSRC_KIND_SYSTEM, ZX_RSRC_SYSTEM_IOMMU_BASE, 1,
                            "iommu", 5, &resource);
    if (rc)
        return rc;
    zx_iommu_desc_dummy_t desc = {0};
    rc = zx_iommu_create(resource, ZX_IOMMU_TYPE_DUMMY, &desc, sizeof desc, &tee_iommu);
    zx_handle_close(resource);
    if (!rc)
        rc = tee_port_open(zx_deadline_after(1000000000L));
    return rc ? rc : start_disk(candidate);
}

// Borrow system. The core still needs it to create its other resources.
int fl_test_devices(zx_handle_t system) {
    if (!system || tee_mmio || tee_port.closed)
        return ZX_ERR_BAD_STATE;
    int rc = open_devices(system);
    if (rc)
        fl_test_stop();
    return rc;
}

static int block_io(uint64_t block, const void *src, void *dst) {
    if (!disk.ready)
        return ZX_ERR_BAD_STATE;
    if (block >= BLOCKS)
        return ZX_ERR_OUT_OF_RANGE;
    if (!src && !dst)
        return ZX_ERR_INVALID_ARGS;
    if (src)
        memcpy((void *)disk.q->data, src, BLOCK);
    int rc = submit(src ? REQUEST_WRITE : REQUEST_READ, block);
    if (rc) {
        disk.ready = 0;
        return rc;
    }
    if (dst)
        memcpy(dst, (const void *)disk.q->data, BLOCK);
    return 0;
}
int fl_test_read_block(uint64_t block, void *data) {
    return block_io(block, NULL, data);
}
int fl_test_write_block(uint64_t block, const void *data) {
    return block_io(block, data, NULL);
}
int fl_test_sync(void) {
    if (!disk.ready)
        return ZX_ERR_BAD_STATE;
    disk.ready = 0;
    int rc = submit(REQUEST_FLUSH, 0);
    int reset = disk_stop();
    return rc ? rc : reset;
}
