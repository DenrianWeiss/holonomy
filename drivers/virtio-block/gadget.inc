// SPDX-License-Identifier: GPL-2.0-only
// virtio-console MULTIPORT transport for FunctionFS and optional vtest.
// Port zero is reserved. Device 3, control queues 2/3, data queues 4..7 and optional renderer queue pairs from 8.
#include "../ipc/virgl.h"
#include "render-tx.h"
#include "../fuchsia-extension/trace-port.h"
// The launcher owns DMA and the producer side of the supervisor-only sockets.
enum { VG_COUNT = FL_VTEST_SESSIONS + 4, VG_SLOTS = 32, VG_RX = 64, VG_MTU = 65536, VG_RENDER_BYTES = 256 * 1024 };
struct vg_control { uint32_t port; uint16_t event, value; };
struct vg_ring {
    struct descriptor desc[VG_RX];
    uint16_t flags, avail, ring[VG_RX], pad[2];
    uint16_t used_flags, used;
    struct { uint32_t id, size; } response[VG_RX];
    _Alignas(64) unsigned char data[VG_RENDER_BYTES];
};
_Static_assert(offsetof(struct vg_ring, used_flags) % 4 == 0, "split ring alignment");
struct vg_port {
    zx_handle_t tx, rx;
    unsigned ready, named, connected, online;
    size_t offset;
    uint16_t render_read, rx_slots;
    struct vg_tx render_tx;
};
static struct {
    volatile uint32_t *regs;
    volatile struct vg_ring *rings;
    zx_paddr_t pa;
    zx_handle_t pin, bti;
    struct vg_port port[VG_COUNT];
    uint16_t ctrl_read;
    thrd_t thread;
    atomic_int stop;
    unsigned count;
    int running;
} vg;
#define VG_BYTES ((sizeof(struct vg_ring) * (2 + 2 * vg.count) + 4095) & ~4095UL)

zx_handle_t fl_gadget_endpoint(unsigned which) {
    return which < vg.count && vg.running ? vg.port[which].rx : 0;
}
static void vg_post(unsigned i, uint32_t bytes) {
    volatile uint32_t *regs = vg.regs;
    volatile struct vg_ring *r = &vg.rings[i-2];
    uint16_t seq = r->avail;
    r->desc[0] = (struct descriptor){vg.pa + (i-2) * sizeof *r + offsetof(struct vg_ring, data),
                                     bytes, i & 1 ? 0 : 2, 0};
    r->ring[seq % VG_SLOTS] = 0;
    BARRIER();
    r->avail = (uint16_t)(seq + 1);
    BARRIER();
    REG(0x50) = i;
}
// Queue all receive slots before DEVICE_READY. The device may publish ADD,
// NAME and OPEN for both functions in one burst, without waiting for a kick.
static void vg_control_buffer(unsigned id) {
    volatile struct vg_ring *r = vg.rings;
    volatile uint32_t *regs = vg.regs;
    uint16_t seq = r->avail;
    r->desc[id] = (struct descriptor){vg.pa + offsetof(struct vg_ring, data) + id * 512, 512, 2, 0};
    r->ring[seq % VG_SLOTS] = id;
    BARRIER();
    r->avail = (uint16_t)(seq + 1);
    BARRIER();
    REG(0x50) = 2;
}
// QEMU may complete a descriptor for every short chardev read.
// Negotiate the RX depth separately, keeping the pinned data size fixed.
_Static_assert(VG_RENDER_BYTES % VG_RX == 0 && VG_RX >= VG_SLOTS, "RX ring geometry");
static void vg_render_post(unsigned queue, unsigned id) {
    volatile struct vg_ring *r = &vg.rings[queue - 2];
    unsigned slots = vg.port[(queue-4)/2].rx_slots;
    unsigned chunk = VG_RENDER_BYTES / slots;
    uint16_t seq = r->avail;
    r->desc[id] = (struct descriptor){vg.pa + (queue - 2) * sizeof *r + offsetof(struct vg_ring, data)
                                     + id * chunk, chunk, 2, 0};
    r->ring[seq % slots] = id;
    BARRIER();
    r->avail = (uint16_t)(seq + 1);
}
static int vg_render_receive(unsigned queue, struct vg_port *p, uint64_t *total, int *busy) {
    volatile uint32_t *regs = vg.regs;
    volatile struct vg_ring *r = &vg.rings[queue - 2];
    unsigned slots = p->rx_slots, chunk = VG_RENDER_BYTES / slots;
    uint16_t start = p->render_read;
    while (p->render_read != r->used && (uint16_t)(p->render_read - start) < slots) {
        BARRIER();
        unsigned slot = p->render_read % slots;
        unsigned id = r->response[slot].id, n = r->response[slot].size;
        if (id >= slots || n > chunk || p->offset > n)
            return ZX_ERR_IO;
        if (p->online && p->offset != n) {
            size_t written = 0;
            int rc = zx_socket_write(p->tx, 0, (const void *)(r->data + id * chunk + p->offset),
                                     n - p->offset, &written);
            if (rc && rc != ZX_ERR_SHOULD_WAIT)
                return rc;
            *total += written;
            p->offset += written;
            if (p->offset < n)
                break;
        }
        p->offset = 0;
        ++p->render_read;
        vg_render_post(queue, id);
    }
    if (p->render_read != start) {
        BARRIER();
        REG(0x50) = queue;
        *busy = 1;
    }
    return 0;
}
// Pipeline renderer uploads without growing the pinned DMA region. Unlike
// RX, publish all freshly filled descriptors with a single MMIO kick.
static int vg_render_send(unsigned queue, struct vg_port *p, uint64_t *total, int *busy) {
    enum { slice = VG_RENDER_BYTES / VG_TX_SLOTS };
    _Static_assert(VG_TX_SLOTS <= VG_SLOTS, "renderer queue capacity");
    volatile uint32_t *regs = vg.regs;
    volatile struct vg_ring *r = &vg.rings[queue - 2];
    struct vg_tx *tx = &p->render_tx;
    uint16_t used = r->used;
    BARRIER();
    while (tx->consumed != used) {
        unsigned slot = tx->consumed % VG_SLOTS;
        if (vg_tx_release(tx, r->response[slot].id))
            return ZX_ERR_IO;
    }
    uint16_t start = r->avail, seq = start;
    for (unsigned id; (id = vg_tx_next(tx)) < VG_TX_SLOTS;) {
        size_t got = 0;
        int rc = zx_socket_read(p->tx, 0, (void *)(r->data + id * slice), slice, &got);
        if (rc == ZX_ERR_SHOULD_WAIT)
            break;
        if (rc)
            return rc;
        if (!got)
            break;
        r->desc[id] = (struct descriptor){vg.pa + (queue - 2) * sizeof *r +
            offsetof(struct vg_ring, data) + id * slice, (uint32_t)got, 0, 0};
        r->ring[seq++ % VG_SLOTS] = id;
        tx->pending |= 1u << id;
        *total += got;
        if (got < slice)
            break;
    }
    if (seq != start) {
        BARRIER();
        r->avail = seq;
        BARRIER();
        REG(0x50) = queue;
        *busy = 1;
    }
    return 0;
}
static int vg_send_ctrl(uint32_t id, unsigned event) {
    volatile struct vg_ring *r = &vg.rings[1];
    zx_time_t until = zx_deadline_after(500000000);
    while (r->used != r->avail) {
        if (atomic_load(&vg.stop) || zx_clock_get_monotonic() >= until)
            return ZX_ERR_TIMED_OUT;
        zx_nanosleep(zx_deadline_after(50000));
    }
    BARRIER();
    struct vg_control msg = {id, event, 1};
    memcpy((void *)r->data, &msg, sizeof msg);
    vg_post(3, sizeof msg);
    return 0;
}
static void vg_drain(zx_handle_t sock) {
    unsigned char buf[1024];
    size_t got;
    while (!zx_socket_read(sock, 0, buf, sizeof buf, &got) && got) {}
}
static void vg_online(struct vg_port *p, unsigned online) {
    if (!p->tx || online == p->online)
        return;
    if (!online) {
        zx_object_signal_peer(p->tx, ZX_USER_SIGNAL_0, ZX_USER_SIGNAL_1);
        // A short socket write can leave a completed receive descriptor
        // pending. CLOSE and the next OPEN may be in the same control batch.
        // Retire that descriptor before accepting the next peer.
        unsigned queue = 4 + 2 * (unsigned)(p - vg.port);
        volatile struct vg_ring *r = &vg.rings[queue - 2];
        p->offset = 0;
        if (queue < 8 && r->used == r->avail) {
            BARRIER();
            vg_post(queue, VG_MTU);
        }
        if (queue >= 8) {
            // No reconnection or replay of a partial vtest command stream.
            zx_handle_close(p->tx);
            p->tx = 0;
        }
        vg_drain(p->rx);
        if (p->tx)
            vg_drain(p->tx);
    } else {
        zx_object_signal_peer(p->tx, ZX_USER_SIGNAL_1, ZX_USER_SIGNAL_0);
    }
    if (p == vg.port + FL_TRACE_PORT - 1) {
        if (online) {
            zx_handle_t writer;
            if (!zx_handle_duplicate(p->rx, ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE |
                                     ZX_RIGHT_WRITE, &writer))
                atomic_store(&fl_trace_writer, writer);
        } else {
            zx_handle_t old = atomic_exchange(&fl_trace_writer, 0);
            if (old)
                zx_handle_close(old);
        }
    }
    p->online = online;
    LOG("FL_GADGET port=%u connected=%u\n", (unsigned)(p - vg.port), online);
}
static int vg_ctrl(const unsigned char *data, unsigned len) {
    struct vg_control msg;
    if (len < sizeof msg)
        return ZX_ERR_IO;
    memcpy(&msg, data, sizeof msg);
    if (!msg.port || msg.port > vg.count)
        return 0;
    struct vg_port *p = &vg.port[msg.port-1];
    if (msg.event == 1) {
        p->ready = 1;
        return vg_send_ctrl(msg.port, 3);
    }
    if (msg.event == 2)
        p->ready = p->connected = p->named = 0;
    if (msg.event == 6)
        p->connected = !!msg.value;
    if (msg.event == 7 && p->ready) {
        static const char *const names[] = {"fl.ffs.adb", "fl.ffs.hdc", "fl.virgl", "fl.virgl4", "fl.virgl5", "fl.trace", "fl.display"};
        _Static_assert(sizeof names / sizeof *names == VG_COUNT, "one name per port");
        const char *name = names[msg.port - 1];
        size_t n = len - sizeof msg;
        if (n && !data[len-1])
            --n;
        if (n != strlen(name) || memcmp(data + sizeof msg, name, n))
            return ZX_ERR_INVALID_ARGS;
        p->named = 1;
        int rc = vg_send_ctrl(msg.port, 6);
        if (rc)
            return rc;
    }
    vg_online(p, p->ready && p->named && p->connected);
    return 0;
}
// One outstanding TX descriptor, shared by all trace producers. The ring
// owns its bytes until used catches up. Bound work per sweep for input/GPU.
static int vg_trace_batch(struct vg_port *p, unsigned queue) {
    volatile struct vg_ring *r = &vg.rings[queue - 2];
    if (!p->online || r->used != r->avail)
        return 0;
    BARRIER();
    size_t n = 0;
    for (unsigned i = 0; i < 256 && n + FL_TRACE_MAX + 1 <= VG_MTU; ++i) {
        size_t got = 0;
        if (zx_socket_read(p->tx, 0, (void *)(r->data + n), FL_TRACE_MAX, &got) || !got)
            break;
        n += got;
        if (r->data[n-1] != '\n')
            r->data[n++] = '\n';
    }
    if (n)
        vg_post(queue, n);
    return !!n;
}
static int vg_worker(void *arg) {
    (void)arg;
    volatile uint32_t *regs = vg.regs;
    uint64_t uploaded = 0, downloaded = 0, sampled = 0;
    zx_time_t hot_until = 0, reply_until = 0, next_report = 0;
    int rc = vg_send_ctrl(UINT32_MAX, 0);
    while (!rc && !atomic_load(&vg.stop)) {
        int busy = 0;
        uint64_t prior = uploaded + downloaded;
        // Queue completions are visible in coherent RAM. Avoid trapping to
        // the hypervisor just to read and clear an empty interrupt register.
        for (unsigned k = 0; k < VG_SLOTS && vg.ctrl_read != vg.rings->used; ++k) {
            BARRIER();
            unsigned slot = vg.ctrl_read++ % VG_SLOTS;
            unsigned id = vg.rings->response[slot].id, n = vg.rings->response[slot].size;
            if (id >= VG_SLOTS || n > 512) {
                rc = ZX_ERR_IO;
                break;
            }
            // One ADD can synchronously produce NAME and OPEN when
            // acknowledged. Replenish before responding, even on a burst.
            unsigned char message[512];
            memcpy(message,(const void *)(vg.rings->data + 512 * id),n);
            vg_control_buffer(id);
            rc = vg_ctrl(message,n);
            if (rc)
                break;
            busy = 1;
        }
        for (unsigned i = 4; !rc && i < 4 + 2 * vg.count; i += 2) {
            volatile struct vg_ring *r = &vg.rings[i-2];
            struct vg_port *p = &vg.port[(i-4)/2];
            if (i == 2 + 2 * FL_TRACE_PORT) {
                // Output only. No host input descriptors are advertised.
                vg_trace_batch(p, i + 1);
                continue;
            }
            if (i >= 8) {
                rc = vg_render_receive(i, p, &downloaded, &busy);
                if (rc)
                    break;
            } else if (r->used == r->avail) {
                BARRIER();
                unsigned slot = (uint16_t)(r->avail - 1) % VG_SLOTS;
                uint32_t n = r->response[slot].size;
                if (r->response[slot].id || n > VG_MTU) {
                    rc = ZX_ERR_IO;
                    break;
                }
                if (p->online && p->offset < n) {
                    size_t wrote = 0;
                    int err = zx_socket_write(p->tx, 0, (const void *)(r->data + p->offset),
                                              n - p->offset, &wrote);
                    if (err && err != ZX_ERR_SHOULD_WAIT) {
                        rc = err;
                        break;
                    }
                    p->offset += wrote;

                }
                if (!p->online || p->offset >= n) {
                    p->offset = 0;
                    vg_post(i, VG_MTU);
                    busy = 1;
                }
            }
            if (!p->online)
                continue;
            if (i >= 8) {
                rc = vg_render_send(i + 1, p, &uploaded, &busy);
                if (rc)
                    break;
                continue;
            }
            ++r;
            if (r->used == r->avail) {
                BARRIER();
                size_t got = 0;
                int err = zx_socket_read(p->tx, 0, (void *)r->data,
                                         VG_MTU, &got);
                if (err && err != ZX_ERR_SHOULD_WAIT) {
                    rc = err;
                    break;
                }
                if (got) {
                    vg_post(i + 1, got);
                    busy = 1;
                }
            }
        }
        if (busy) {
            uint32_t pending = REG(0x60);
            if (pending)
                REG(0x64) = pending;
        }
        int usb_online = vg.port[0].online || vg.port[1].online;
        zx_time_t pause = usb_online ? 500000 : 5000000;
        if (vg.count > 2) {
            zx_time_t now = zx_clock_get_monotonic();
            if (busy)
                hot_until = now + 10000000;
            // Full-frame GETs can spend tens of milliseconds in Metal
            // and LZ4 before the first reply descriptor becomes visible.
            // Keep the short tail specific to renderer traffic. Idle
            // sockets still sleep, and local commands wake immediately.
            if (uploaded + downloaded != prior)
                reply_until = now + 64000000;
            if (now < hot_until)
                pause = 50000;
            else if (now < reply_until)
                pause = 200000;
            else if (!usb_online)
                pause = 10000000;
            if (now >= next_report && uploaded + downloaded != sampled) {
                LOG("FL_VTEST ms=%lu sent=%lu received=%lu\n",
                    (unsigned long)(now / 1000000), (unsigned long)uploaded, (unsigned long)downloaded);
                sampled = uploaded + downloaded;
                next_report = now + 5000000000LL;
            }
        }
        if (!busy) {
            // Incoming replies have no local signal. Use a timed wait and
            // wake immediately on a guest command if TX is available.
            zx_wait_item_t items[FL_VTEST_SESSIONS+1];
            unsigned count = 0;
            // Do not wake for individual log lines. Coalesce for up to 10 ms.
            for (unsigned j = 2; j < vg.count; ++j) {
                if (j == FL_TRACE_PORT-1) continue;
                struct vg_port *p = &vg.port[j];
                if (!p->online)
                    continue;
                zx_signals_t signals = p->render_tx.pending != VG_TX_FULL ? ZX_SOCKET_READABLE : 0;
                // RX ring starts at queue 4 + 2*j, indexed from queue 2.
                // If a completed descriptor could not fit, wait for space
                // instead of sleeping through the consumer's next read.
                if (p->render_read != vg.rings[2 + 2*j].used)
                    signals |= ZX_SOCKET_WRITABLE;
                if (signals)
                    items[count++] = (zx_wait_item_t){p->tx, signals, 0};
            }
            if (count)
                zx_object_wait_many(items, count, zx_deadline_after(pause));
            else
                zx_nanosleep(zx_deadline_after(pause));
        }
    }
    for (unsigned i = 0; i < vg.count; ++i)
        vg_online(&vg.port[i], 0);
    if (rc)
        LOG("FL_GADGET transport error=%d\n", rc);
    return rc;
}
static int vg_stop(void) {
    if (!vg.regs)
        return 0;
    if (vg.running) {
        atomic_store(&vg.stop, 1);
        int status;
        if (thrd_join(vg.thread, &status) != thrd_success)
            return ZX_ERR_BAD_STATE;
        vg.running = 0;
    }
    volatile uint32_t *regs = vg.regs;
    REG(0x70) = 0;
    BARRIER();
    zx_time_t until = zx_deadline_after(100000000);
    while (REG(0x70))
        if (zx_clock_get_monotonic() >= until)
            return ZX_ERR_TIMED_OUT;
    BARRIER();
    if (vg.pin)
        TRY(zx_pmt_unpin(vg.pin));
    if (vg.rings)
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)vg.rings, VG_BYTES);
    if (vg.bti)
        zx_handle_close(vg.bti);
    for (unsigned i = 0; i < vg.count; ++i) {
        if (vg.port[i].tx)
            zx_handle_close(vg.port[i].tx);
        if (vg.port[i].rx)
            zx_handle_close(vg.port[i].rx);
    }
    memset(&vg, 0, sizeof vg);
    return 0;
}
static int vg_start(uintptr_t mmio, zx_handle_t iommu) {
    for (unsigned i = 0; i < 32; ++i) {
        volatile uint32_t *regs = (void *)(mmio + 512 * i);
        if (REG(0) != 0x74726976 || REG(4) != 2 || REG(8) != 3 || REG(0x70))
            continue;
        REG(0x14) = 0;
        BARRIER();
        unsigned ports = REG(0x104);
        if (!(REG(0x10) & 2) || (ports < 3 || ports > VG_COUNT + 1))
            continue;
        if (vg.regs)
            return ZX_ERR_ALREADY_EXISTS;
        vg.count = ports - 1;
        vg.regs = regs;
    }
    if (!vg.regs)
        return 0;
    volatile uint32_t *regs = vg.regs;
    REG(0x70) = 1;
    REG(0x70) = 3;
    REG(0x14) = 1;
    BARRIER();
    if (!(REG(0x10) & 1))
        return ZX_ERR_NOT_SUPPORTED;
    REG(0x24) = 0;
    REG(0x20) = 2;
    REG(0x24) = 1;
    REG(0x20) = 1;
    REG(0x70) = 11;
    BARRIER();
    if (REG(0x70) != 11)
        return ZX_ERR_NOT_SUPPORTED;
    TRY(zx_bti_create(iommu, 0, 12, &vg.bti));
    zx_handle_t vmo;
    TRY(zx_vmo_create_contiguous(vg.bti, VG_BYTES, 0, &vmo));
    uintptr_t va;
    int rc = zx_vmar_map(zx_vmar_root_self(), 3, 0, vmo, 0, VG_BYTES, &va);
    if (!rc) {
        vg.rings = (void *)va;
        rc = zx_bti_pin(vg.bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS,
                        vmo, 0, VG_BYTES, &vg.pa, 1, &vg.pin);
    }
    zx_handle_close(vmo);
    if (rc)
        return rc;
    for (unsigned i = 0; i < vg.count; ++i)
        TRY(zx_socket_create(i == FL_TRACE_PORT - 1 ? ZX_SOCKET_DATAGRAM : 0, &vg.port[i].tx, &vg.port[i].rx));
    for (unsigned i = 2; i < 4 + 2 * vg.count; ++i) {
        REG(0x30) = i;
        BARRIER();
        if (REG(0x34) < VG_SLOTS || REG(0x44))
            return ZX_ERR_NOT_SUPPORTED;
        volatile struct vg_ring *r = &vg.rings[i-2];
        r->flags = 1;
        uint64_t base = vg.pa + (i-2) * sizeof *r;
        uint64_t avail = base + offsetof(struct vg_ring, flags);
        uint64_t used = base + offsetof(struct vg_ring, used_flags);
        unsigned slots = VG_SLOTS;
        if (i >= 8 && !(i & 1) && i != 2 + 2 * FL_TRACE_PORT) {
            if (REG(0x34) >= VG_RX) slots = VG_RX;
            vg.port[(i-4)/2].rx_slots = slots;
            LOG("FL_RENDER_RX queue=%u slots=%u chunk=%u\n",i,slots,VG_RENDER_BYTES/slots);
        }
        REG(0x38) = slots;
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
    if (REG(0x70) != 15)
        return ZX_ERR_BAD_STATE;
    for (unsigned i = 0; i < VG_SLOTS; ++i)
        vg_control_buffer(i);
    for (unsigned i = 4; i <= 6; i += 2)
        vg_post(i, VG_MTU);
    for (unsigned queue = 8; queue < 4 + 2 * vg.count; queue += 2) {
        if (queue == 2 + 2 * FL_TRACE_PORT) continue;
        for (unsigned id = 0; id < vg.port[(queue-4)/2].rx_slots; ++id)
            vg_render_post(queue, id);
        BARRIER();
        REG(0x50) = queue;
    }
    if (thrd_create(&vg.thread, vg_worker, NULL) != thrd_success)
        return ZX_ERR_NO_RESOURCES;
    vg.running = 1;
    return 0;
}
