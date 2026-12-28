// SPDX-License-Identifier: GPL-2.0-only
// Modern virtio-mmio Ethernet. The launcher owns the MMIO window. No guest
// process receives a device handle, physical address, or shared DMA mapping.
#include "net.h"
#include <errno.h>
enum {
    VN_MAC = 1 << 5, VN_STATUS = 1 << 16, VN_RX = 0, VN_TX = 1,
    VN_N = 64, VN_HEADER = 12, VN_STRIDE = 1536
};
struct vn_ring {
    struct descriptor desc[VN_N];
    uint16_t flags, avail, ring[VN_N];
    uint16_t used_flags, used;
    struct { uint32_t id, len; } result[VN_N];
    _Alignas(64) uint8_t data[VN_N][VN_STRIDE];
};
enum { VN_BYTES = (sizeof(struct vn_ring) + 4095) & ~4095u };
_Static_assert(offsetof(struct vn_ring, used_flags) % 4 == 0, "virtio used alignment");
_Static_assert(VN_STRIDE >= VN_HEADER + FL_VNET_MAX, "virtio-net packet storage");
_Static_assert(VN_N == 64, "one TX ownership bit per descriptor");

struct vn_queue {
    volatile struct vn_ring *dma;
    zx_handle_t vmo, pin;
    uint16_t next;
};
static struct {
    volatile uint32_t *regs;
    zx_handle_t bti;
    struct vn_queue q[2];
    uint64_t tx_inflight;
    uint32_t features;
    int live;
} vn;

static int vn_fault(void) {
    vn.live = 0;
    return -EIO;
}

int fl_vnet_stop(void) {
    volatile uint32_t *regs = vn.regs;
    vn.live = 0;
    if (regs) {
        REG(0x70) = 0;
        BARRIER();
        zx_time_t end = zx_deadline_after(1000000000L);
        while (REG(0x70)) {
            if (zx_clock_get_monotonic() >= end)
                return -ETIMEDOUT; // device may still DMA, keep mappings and pins
        }
        BARRIER();
        vn.regs = NULL;
    }
    for (unsigned i = 0; i < 2; i++) {
        struct vn_queue *t = vn.q + i;
        if (t->pin && zx_pmt_unpin(t->pin))
            return -EIO;
        t->pin = 0;
        if (t->dma && zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)t->dma, VN_BYTES))
            return -EIO;
        t->dma = NULL;
        if (t->vmo)
            zx_handle_close(t->vmo);
        t->vmo = 0;
    }
    if (vn.bti)
        zx_handle_close(vn.bti);
    memset(&vn, 0, sizeof vn);
    return 0;
}

static int vn_queue_setup(unsigned index) {
    volatile uint32_t *regs = vn.regs;
    struct vn_queue *t = vn.q + index;
    REG(0x30) = index;
    BARRIER();
    if (REG(0x44) || REG(0x34) < VN_N)
        return -ENOSPC;
    uintptr_t address;
    zx_paddr_t phys;
    if (zx_vmo_create_contiguous(vn.bti, VN_BYTES, 0, &t->vmo) ||
        zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, t->vmo, 0, VN_BYTES, &address))
        return -ENOMEM;
    volatile struct vn_ring *q = t->dma = (void *)address;
    if (zx_bti_pin(vn.bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS,
                   t->vmo, 0, VN_BYTES, &phys, 1, &t->pin))
        return -EIO;
    // Without MRG_RXBUF every frame, including the modern 12-byte header,
    // fits one descriptor. Split rings, no offloads and no control queue.
    q->flags = 1; // polling, no used-buffer interrupts
    for (unsigned i = 0; i < VN_N; ++i) {
        q->desc[i] = (struct descriptor){
            phys + offsetof(struct vn_ring, data) + i * VN_STRIDE,
            VN_STRIDE, index == VN_RX ? 2 : 0, 0
        };
        q->ring[i] = i;
    }
    if (index == VN_RX)
        q->avail = VN_N;
    uint64_t avail = phys + offsetof(struct vn_ring, flags);
    uint64_t used = phys + offsetof(struct vn_ring, used_flags);
    REG(0x38) = VN_N;
    REG(0x80) = phys;
    REG(0x84) = phys >> 32;
    REG(0x90) = avail;
    REG(0x94) = avail >> 32;
    REG(0xa0) = used;
    REG(0xa4) = used >> 32;
    BARRIER();
    REG(0x44) = 1;
    BARRIER();
    return REG(0x44) == 1 ? 0 : -EIO;
}

int fl_vnet_info(uint8_t mac[6]) {
    volatile uint32_t *regs = vn.regs;
    if (!regs)
        return -ENODEV;
    if (!mac)
        return -EINVAL;
    if (!vn.live || REG(0x70) != 15)
        return vn_fault();
    uint32_t interrupts = REG(0x60) & 3;
    if (interrupts)
        REG(0x64) = interrupts;
    for (unsigned n = 0; n < 8; n++) {
        uint32_t generation = REG(0xfc);
        BARRIER();
        uint32_t first = REG(0x100), last = REG(0x104);
        BARRIER();
        if (REG(0xfc) != generation)
            continue;
        if ((first & 1) || (!first && !(last & 0xffff)))
            return -EINVAL;
        memcpy(mac, &first, 4);
        memcpy(mac + 4, &last, 2);
        return !(vn.features & VN_STATUS) || (last & (1u << 16));
    }
    return -EAGAIN;
}

static int vn_setup(volatile uint32_t *regs, zx_handle_t iommu) {
    vn.regs = regs;
    REG(0x70) = 1;
    REG(0x70) = 3;
    REG(0x14) = 0;
    BARRIER();
    vn.features = REG(0x10) & (VN_MAC | VN_STATUS);
    REG(0x14) = 1;
    BARRIER();
    if (!(vn.features & VN_MAC) || !(REG(0x10) & 1))
        return -ENOTSUP;
    REG(0x24) = 0;
    REG(0x20) = vn.features;
    REG(0x24) = 1;
    REG(0x20) = 1; // VIRTIO_F_VERSION_1
    REG(0x70) = 11;
    BARRIER();
    if (!(REG(0x70) & 8) || zx_bti_create(iommu, 0, 13, &vn.bti))
        return -EIO;
    int rc = vn_queue_setup(VN_RX);
    if (!rc)
        rc = vn_queue_setup(VN_TX);
    if (rc)
        return rc;
    REG(0x70) = 15;
    BARRIER();
    vn.live = 1;
    uint8_t mac[6];
    rc = fl_vnet_info(mac);
    if (rc < 0)
        return rc;
    REG(0x50) = VN_RX;
    return 0;
}

int fl_vnet_start(uintptr_t addr, zx_handle_t iommu) {
    if (vn.regs || vn.bti)
        return -EBUSY;
    for (unsigned i = 0; i < 32; i++) {
        volatile uint32_t *regs = (void *)(addr + i * 512);
        if (REG(0) != 0x74726976 || REG(4) != 2 || REG(8) != 1 || REG(0x70))
            continue;
        int rc = vn_setup(regs, iommu);
        LOG("FL_VNET slot=%u rc=%d features=%x\n", i, rc, vn.features);
        if (rc) {
            int cleanup = fl_vnet_stop();
            if (cleanup)
                return cleanup;
        }
        return rc;
    }
    return 0; // optional
}

static void vn_publish(volatile struct vn_ring *q, unsigned index, unsigned id) {
    volatile uint32_t *regs = vn.regs;
    uint16_t slot = q->avail;
    q->ring[slot % VN_N] = id;
    BARRIER();
    q->avail = (uint16_t)(slot + 1);
    BARRIER();
    REG(0x50) = index;
}

int fl_vnet_tx(const void *frame, size_t len) {
    if (!vn.live)
        return vn.regs ? -EIO : -ENODEV;
    if (!frame)
        return -EINVAL;
    if (len < 14 || len > FL_VNET_MAX)
        return -EMSGSIZE;
    struct vn_queue *t = vn.q + VN_TX;
    volatile struct vn_ring *q = t->dma;
    uint16_t used = q->used;
    BARRIER();
    if ((uint16_t)(used - t->next) > VN_N)
        return vn_fault();
    while (used != t->next) {
        unsigned id = q->result[t->next % VN_N].id;
        if (id >= VN_N || !(vn.tx_inflight & (UINT64_C(1) << id)))
            return vn_fault();
        vn.tx_inflight &= ~(UINT64_C(1) << id);
        t->next++;
    }
    if (vn.tx_inflight == UINT64_MAX)
        return 0;
    unsigned id = __builtin_ctzll(~vn.tx_inflight);
    vn.tx_inflight |= UINT64_C(1) << id;
    uint8_t *data = (uint8_t *)q->data[id];
    memset(data, 0, VN_HEADER);
    memcpy(data + VN_HEADER, frame, len);
    // Supply Ethernet padding ourselves, excluding the FCS. A reused
    // descriptor must never append bytes from the preceding packet.
    size_t wire = len < 60 ? 60 : len;
    if (wire > len)
        memset(data + VN_HEADER + len, 0, wire - len);
    q->desc[id].len = VN_HEADER + wire;
    vn_publish(q, VN_TX, id);
    return (int)len;
}

int fl_vnet_rx(void *frame, size_t capacity) {
    if (!vn.live)
        return vn.regs ? -EIO : -ENODEV;
    if (!frame)
        return -EINVAL;
    struct vn_queue *t = vn.q + VN_RX;
    volatile struct vn_ring *q = t->dma;
    uint16_t count = (uint16_t)(q->used - t->next);
    if (!count)
        return 0;
    BARRIER();
    if (count > VN_N)
        return vn_fault();
    unsigned pos = t->next % VN_N;
    unsigned id = q->result[pos].id, bytes = q->result[pos].len;
    if (id >= VN_N || bytes > VN_STRIDE)
        return vn_fault();
    const volatile uint8_t *data = q->data[id];
    int rc = -EMSGSIZE;
    if (bytes >= VN_HEADER + 14 && bytes <= VN_HEADER + FL_VNET_MAX &&
        bytes - VN_HEADER <= capacity) {
        if ((data[0] & 1) || data[1]) { // unexpected NEEDS_CSUM or GSO
            rc = -EPROTO;
        } else {
            rc = (int)(bytes - VN_HEADER);
            memcpy(frame, (const void *)(data + VN_HEADER), rc);
        }
    }
    t->next++;
    vn_publish(q, VN_RX, id);
    return rc;
}
