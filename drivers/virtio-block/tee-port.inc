// SPDX-License-Identifier: GPL-2.0-only
// QEMU virtconsole, port 0. Without MULTIPORT the device uses only RX (0)
// and TX (1). No control messages, IRQs, logging, or persistent guest fd.
// One launcher thread owns the port and the entire request/response pair.
enum { TEE_RING = 8, TEE_BYTES = 128, TEE_PAGE = 4096 };
struct tee_queue {
    struct descriptor desc[TEE_RING];
    uint16_t flags, avail, ring[TEE_RING], pad[2];
    uint16_t used_flags, used;
    struct { uint32_t id, len; } result[TEE_RING];
    _Alignas(64) unsigned char data[TEE_BYTES];
};
_Static_assert(offsetof(struct tee_queue, used_flags) % 4 == 0 &&
               sizeof(struct tee_queue) * 2 <= TEE_PAGE, "virtconsole split rings");
static struct {
    volatile uint32_t *regs;
    volatile struct tee_queue *q;
    zx_paddr_t phys;
    zx_handle_t bti, pin;
    int closed;
} tee_port;

static int tee_reset(volatile uint32_t *regs, zx_time_t until) {
    REG(0x70) = 0;
    BARRIER();
    while (REG(0x70)) {
        if (zx_clock_get_monotonic() >= until)
            return ZX_ERR_TIMED_OUT;
        zx_nanosleep(zx_deadline_after(50000));
    }
    BARRIER();
    return 0;
}

static void tee_wipe(volatile unsigned char *p, size_t len) {
    while (len--)
        *p++ = 0;
}

int tee_port_stop(void) {
    tee_port.closed = 1;
    if (tee_port.regs) {
        // Never unpin memory while the device may still own a descriptor.
        // If reset cannot be confirmed, a later stop can retry the reset.
        int rc = tee_reset(tee_port.regs, zx_deadline_after(100000000L));
        if (rc)
            return rc;
        tee_port.regs = NULL;
    }
    if (tee_port.q)
        tee_wipe((volatile unsigned char *)tee_port.q, TEE_PAGE);
    if (tee_port.pin) {
        int rc = zx_pmt_unpin(tee_port.pin);
        tee_port.pin = ZX_HANDLE_INVALID;
        if (rc)
            return rc;
    }
    if (tee_port.q) {
        int rc = zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)tee_port.q, TEE_PAGE);
        if (rc)
            return rc;
        tee_port.q = NULL;
    }
    if (tee_port.bti) {
        int rc = zx_handle_close(tee_port.bti);
        tee_port.bti = ZX_HANDLE_INVALID;
        return rc;
    }
    return 0;
}

static int tee_port_open(zx_time_t until) {
    if (!tee_mmio || !tee_iommu)
        return ZX_ERR_IO_NOT_PRESENT;
    volatile uint32_t *candidate = NULL;
    for (unsigned slot = 0; slot < 32; ++slot) {
        volatile uint32_t *regs = (void *)(tee_mmio + slot * 512);
        if (REG(0) != 0x74726976 || REG(8) != 3)
            continue;
#ifdef FL_CORE_LAUNCH
        // The already negotiated FunctionFS/vtest MULTIPORT console is
        // owned by vg_worker. Only the dedicated port-zero device can
        // carry the store protocol. Do not probe or reset the other bus.
        if (vg.running && regs == vg.regs)
            continue;
#endif
        // Never choose between competing consoles or take an active one.
        if (candidate || REG(4) != 2 || REG(0x70))
            return ZX_ERR_BAD_STATE;
        candidate = regs;
    }
    if (!candidate)
        return ZX_ERR_IO_NOT_PRESENT;
    volatile uint32_t *regs = tee_port.regs = candidate;
    int rc = tee_reset(regs, until);
    if (rc)
        return rc;
    REG(0x70) = 1;
    REG(0x70) = 3;
    REG(0x14) = 1;
    BARRIER();
    if (!(REG(0x10) & 1))
        return ZX_ERR_NOT_SUPPORTED;
    REG(0x24) = 0;
    REG(0x20) = 0;
    REG(0x24) = 1;
    REG(0x20) = 1; // VIRTIO_F_VERSION_1 only
    REG(0x70) = 11;
    BARRIER();
    if (REG(0x70) != 11)
        return ZX_ERR_NOT_SUPPORTED;
    rc = zx_bti_create(tee_iommu, 0, 3, &tee_port.bti);
    if (rc)
        return rc;
    zx_handle_t vmo;
    rc = zx_vmo_create_contiguous(tee_port.bti, TEE_PAGE, 0, &vmo);
    if (rc)
        return rc;
    uintptr_t addr;
    rc = zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                     0, vmo, 0, TEE_PAGE, &addr);
    if (!rc) {
        tee_port.q = (void *)addr;
        memset((void *)addr, 0, TEE_PAGE);
        rc = zx_bti_pin(tee_port.bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS,
                        vmo, 0, TEE_PAGE, &tee_port.phys, 1, &tee_port.pin);
    }
    zx_handle_close(vmo);
    if (rc)
        return rc;
    for (unsigned i = 0; i < 2; ++i) {
        REG(0x30) = i;
        BARRIER();
        if (REG(0x34) < TEE_RING || REG(0x44))
            return ZX_ERR_NOT_SUPPORTED;
        tee_port.q[i].flags = 1; // VIRTQ_AVAIL_F_NO_INTERRUPT
        uint64_t base = tee_port.phys + i * sizeof(struct tee_queue);
        uint64_t avail = base + offsetof(struct tee_queue, flags);
        uint64_t used = base + offsetof(struct tee_queue, used_flags);
        REG(0x38) = TEE_RING;
        REG(0x80) = base;
        REG(0x84) = base >> 32;
        REG(0x90) = avail;
        REG(0x94) = avail >> 32;
        REG(0xa0) = used;
        REG(0xa4) = used >> 32;
        BARRIER();
        REG(0x44) = 1;
        BARRIER();
        if (!REG(0x44))
            return ZX_ERR_BAD_STATE;
    }
    REG(0x70) = 15;
    BARRIER();
    return REG(0x70) == 15 ? 0 : ZX_ERR_BAD_STATE;
}

static void tee_post(unsigned i, unsigned len) {
    volatile struct tee_queue *q = tee_port.q + i;
    volatile uint32_t *regs = tee_port.regs;
    uint16_t seq = q->avail;
    q->desc[0] = (struct descriptor){
        tee_port.phys + i * sizeof *q + offsetof(struct tee_queue, data), len, i ? 0 : 2, 0};
    q->ring[seq % TEE_RING] = 0;
    BARRIER();
    q->avail = (uint16_t)(seq + 1);
    BARRIER();
    REG(0x50) = i;
}

static int tee_wait(unsigned i, zx_time_t until, unsigned *bytes) {
    volatile struct tee_queue *q = tee_port.q + i;
    volatile uint32_t *regs = tee_port.regs;
    uint16_t seq = (uint16_t)(q->avail - 1);
    while (q->used == seq) {
        if (zx_clock_get_monotonic() >= until)
            return ZX_ERR_TIMED_OUT;
        if (REG(0x70) != 15)
            return ZX_ERR_BAD_STATE;
        zx_nanosleep(zx_deadline_after(50000));
    }
    if (zx_clock_get_monotonic() >= until)
        return ZX_ERR_TIMED_OUT;
    BARRIER();
    REG(0x64) = REG(0x60);
    unsigned slot = seq % TEE_RING;
    if (q->used != (uint16_t)(seq + 1) || q->result[slot].id || REG(0x70) != 15)
        return ZX_ERR_IO_DATA_INTEGRITY;
    *bytes = q->result[slot].len;
    return 0;
}

int tee_port_call(const void *tx, size_t txlen, void *rx, size_t rxlen) {
    enum { TEE_CALL_MAX = 2u << 20 };
    if ((!txlen && !rxlen) || txlen > TEE_CALL_MAX || rxlen > TEE_CALL_MAX ||
        (txlen && !tx) || (rxlen && !rx))
        return ZX_ERR_INVALID_ARGS;
    if (tee_port.closed)
        return ZX_ERR_BAD_STATE;
    zx_time_t until = zx_deadline_after(30000000000L);
    int rc = tee_port.regs ? 0 : tee_port_open(until);
    unsigned bytes;
    if (rc)
        goto failed;
    if (rxlen)
        tee_post(0, rxlen < TEE_BYTES ? rxlen : TEE_BYTES);
    const unsigned char *source = tx;
    for (size_t sent = 0; sent < txlen;) {
        size_t chunk = txlen - sent;
        if (chunk > TEE_BYTES)
            chunk = TEE_BYTES;
        memcpy((void *)tee_port.q[1].data, source + sent, chunk);
        tee_post(1, chunk);
        rc = tee_wait(1, until, &bytes);
        if (rc)
            goto failed;
        if (bytes > chunk) {
            rc = ZX_ERR_IO_DATA_INTEGRITY;
            goto failed;
        }
        tee_wipe(tee_port.q[1].data, chunk);
        sent += chunk;
    }
    // The socket is a stream. A short RX completion is a fragment. Erase a
    // partial reply on failure so it never becomes a visible result.
    for (size_t got = 0; got < rxlen;) {
        rc = tee_wait(0, until, &bytes);
        if (rc)
            goto failed;
        if (!bytes || bytes > TEE_BYTES || bytes > rxlen - got) {
            rc = ZX_ERR_IO_DATA_INTEGRITY;
            goto failed;
        }
        memcpy((unsigned char *)rx + got, (const void *)tee_port.q[0].data, bytes);
        tee_wipe(tee_port.q[0].data, bytes);
        got += bytes;
        if (got < rxlen)
            tee_post(0, rxlen - got < TEE_BYTES ? rxlen - got : TEE_BYTES);
    }
    return 0;
failed:
    if (rx && rxlen)
        tee_wipe(rx, rxlen);
    tee_port_stop();
    return rc;
}
