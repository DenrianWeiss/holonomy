// SPDX-License-Identifier: GPL-2.0-only
// Device 18, modern virtio-mmio. Publish only devices that negotiated a live
// receive queue. Input is strictly one way, LED and feedback are not exposed.
#include "input-route.h"
#include <threads.h>
#include <stdatomic.h>
enum { IQ = 64 };
struct input_dma {
    struct descriptor desc[IQ];
    uint16_t flags, avail, ring[IQ];
    uint16_t used_flags, used;
    uint32_t result[2*IQ];
    struct vi_code data[IQ];
};
_Static_assert(sizeof(struct input_dma) <= 4096, "virtio input queue");
static struct input_transport {
    volatile uint32_t *mmio;
    volatile struct input_dma *dma;
    zx_handle_t pin, vmo;
    uint16_t next;
    struct input_batch pending;
} input_links[VI_MAX];
static struct vi_board input_board;
static struct input_pair input_routes;
static zx_handle_t input_tx, input_rx, input_bti;
static thrd_t input_thread;
static atomic_int input_running;
zx_handle_t fl_take_input(void) {
    zx_handle_t h = input_rx;
    input_rx = 0;
    return h;
}
static size_t input_cfg(volatile uint32_t *regs, unsigned selector, unsigned code,
                        void *dest, size_t limit) {
    volatile uint8_t *cfg = (volatile uint8_t *)(regs + 0x100 / 4);
    cfg[1] = code;
    cfg[0] = selector;
    BARRIER();
    unsigned n = cfg[2];
    if (n > 128 || n > limit)
        return 0;
    // HVF only decodes MMIO faults whose data abort syndrome has ISV set.
    // Keep explicit base+index ldrb so the compiler cannot create a
    // post-indexed load with an invalid syndrome.
    for (unsigned i = 0; i < n; ++i) {
        uint8_t byte;
        __asm__ volatile("ldrb %w0, [%1]" : "=r"(byte) : "r"(cfg + 8 + i) : "memory");
        ((uint8_t *)dest)[i] = byte;
    }
    return n;
}
static int input_release(struct input_transport *t) {
    volatile uint32_t *regs = t->mmio;
    if (!regs)
        return 0;
    REG(0x70) = 0;
    BARRIER();
    zx_time_t deadline = zx_deadline_after(1000000000L);
    while (REG(0x70))
        if (zx_clock_get_monotonic() >= deadline) {
            LOG("FL_INPUT reset timeout mmio=%p\n", (void *)regs);
            // Device may still own DMA descriptors. Keep handles and pins.
            return ZX_ERR_TIMED_OUT;
        }
    if (t->pin) {
        int rc = zx_pmt_unpin(t->pin);
        if (rc) {
            LOG("FL_INPUT unpin error=%d\n", rc);
            return rc;
        }
        t->pin = 0;
    }
    if (t->dma)
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)t->dma, 4096);
    if (t->vmo)
        zx_handle_close(t->vmo);
    *t = (struct input_transport){0};
    return 0;
}
static int input_setup(volatile uint32_t *regs, struct input_transport *t, struct vi_caps *c,
                       unsigned source) {
    t->mmio = regs;
    REG(0x70) = 3;
    REG(0x14) = 1;
    if (!(REG(0x10) & 1))
        return -1;
    REG(0x24) = 0;
    REG(0x20) = 0;
    REG(0x24) = 1;
    REG(0x20) = 1;
    REG(0x70) = 11;
    if (!(REG(0x70) & 8))
        return -1;
    *c = (struct vi_caps){0};
    if (!input_cfg(regs, 1, 0, c->name, 128) ||
        input_cfg(regs, 3, 0, c->id, sizeof c->id) != sizeof c->id)
        return -1;
    input_cfg(regs, 0x10, 0, &c->properties, sizeof c->properties);
    c->types = 1; // EV_SYN
    if (input_cfg(regs, 0x11, 1, c->keys, sizeof c->keys))
        c->types |= 2;
    if (input_cfg(regs, 0x11, 2, c->rel, sizeof c->rel))
        c->types |= 4;
    if (input_cfg(regs, 0x11, 3, c->abs, sizeof c->abs)) {
        c->types |= 8;
        for (unsigned i = 0; i < 64; ++i)
            if ((c->abs[i / 8] & (1u << (i % 8))) &&
                input_cfg(regs, 0x12, i, &c->axes[i].min, 20) != 20)
                return -1;
    }
    if (c->types == 1 || vi_mt_init(c))
        return -1;
    c->source = source;
    REG(0x30) = 0;
    if (REG(0x34) < IQ || REG(0x44))
        return -1;
    REG(0x38) = IQ;
    uintptr_t addr;
    uint64_t phys;
    TRY(zx_vmo_create_contiguous(input_bti, 4096, 0, &t->vmo));
    TRY(zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, t->vmo,
                    0, 4096, &addr));
    volatile struct input_dma *q = t->dma = (void *)addr;
    TRY(zx_bti_pin(input_bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS,
                   t->vmo, 0, 4096, &phys, 1, &t->pin));
    for (unsigned i = 0; i < IQ; ++i) {
        q->desc[i] = (struct descriptor){phys + offsetof(struct input_dma, data) +
                     i * sizeof(struct vi_code), sizeof(struct vi_code), 2, 0};
        q->ring[i] = i;
    }
    q->avail = IQ;
    q->flags = 1;
    uint64_t av = phys + offsetof(struct input_dma, flags);
    uint64_t used = phys + offsetof(struct input_dma, used_flags);
    REG(0x80) = phys;
    REG(0x84) = phys >> 32;
    REG(0x90) = av;
    REG(0x94) = av >> 32;
    REG(0xa0) = used;
    REG(0xa4) = used >> 32;
    BARRIER();
    REG(0x44) = 1;
    REG(0x70) = 15;
    REG(0x50) = 0;
    return 0;
}
static int input_pump(void *arg) {
    (void)arg;
    zx_time_t active_until = 0;
    while (atomic_load(&input_running)) {
        for (unsigned n = 0; n < input_board.count; ++n) {
            struct input_transport *t = &input_links[n];
            volatile struct input_dma *q = t->dma;
            volatile uint32_t *regs = t->mmio;
            uint16_t used = q->used;
            if (used == t->next)
                continue;
            BARRIER();
            if ((uint16_t)(used - t->next) > IQ)
                goto done;
            while (used != t->next) {
                unsigned pos = (t->next % IQ) * 2;
                unsigned id = q->result[pos];
                if (id >= IQ || q->result[pos + 1] != sizeof(struct vi_code))
                    goto done;
                struct input_batch *b = &t->pending;
                if (b->next == b->count) {
                    int64_t stamp = zx_clock_get_monotonic();
                    if (q->data[id].type == 2 || q->data[id].type == 3)
                        active_until = stamp + 50000000;
                    input_route(&input_routes, n, q->data[id], b);
                    for (unsigned j = 0; j < b->count; ++j)
                        b->out[j].ingress_ns = stamp;
                }
                while (b->next < b->count) {
                    size_t bytes = 0;
                    int rc = zx_socket_write(input_tx, 0, &b->out[b->next], sizeof b->out[0], &bytes);
                    if (rc == ZX_ERR_SHOULD_WAIT)
                        break;
                    if (rc || bytes != sizeof b->out[0])
                        goto done;
                    ++b->next;
                }
                // A split SYN may already be partially delivered. Keep the
                // descriptor and resume at the unsent packet on backpressure.
                if (b->next != b->count)
                    break;
                q->ring[q->avail % IQ] = id;
                BARRIER();
                q->avail++;
                t->next++;
            }
            BARRIER();
            REG(0x50) = 0;
        }
        // Poll more closely only during a burst of motion. A 50 ms
        // tail bridges 30/60 Hz reports without spinning on idle devices.
        zx_time_t now = zx_clock_get_monotonic();
        zx_nanosleep(now + (now < active_until ? 500000 : 4000000));
    }
done:
    zx_handle_close(input_tx);
    return 0;
}
static int input_stop(void) {
    // input_pump only touches input_tx, link DMA buffers and link MMIO. input_rx
    // belongs to fl_take_input() once taken, or is unreferenced by the thread.
    if (atomic_exchange(&input_running, 0) &&
        thrd_join(input_thread, NULL) != thrd_success) {
        LOG("FL_INPUT worker join failed\n");
        // Thread not confirmed exited: keep its DMA links and handles alive.
        return ZX_ERR_INTERNAL;
    }
    int first = 0;
    for (unsigned i = 0; i < VI_MAX; ++i) {
        int rc = input_release(&input_links[i]);
        if (rc && !first)
            first = rc;
    }
    if (!first) {
        if (input_bti) {
            int rc = zx_handle_close(input_bti);
            if (rc) {
                if (!first)
                    first = rc;
            } else {
                input_bti = 0;
            }
        }
        if (input_rx) {
            int rc = zx_handle_close(input_rx);
            if (rc) {
                if (!first)
                    first = rc;
            } else {
                input_rx = 0;
            }
        }
    }
    return first;
}
static int input_start(uintptr_t addr, zx_handle_t iommu) {
    for (int i = 31; i >= 0 && input_board.count < VI_MAX; --i) {
        volatile uint32_t *regs = (void *)(addr + i * 512);
        if (REG(0) != 0x74726976 || REG(4) != 2 || REG(8) != 18 || REG(0x70))
            continue;
        if (!input_bti)
            TRY(zx_bti_create(iommu, 0, 11, &input_bti));
        unsigned n = input_board.count;
        TRY(input_setup(regs, &input_links[n], &input_board.device[n], (unsigned)i));
        LOG("FL_INPUT index=%u slot=%d types=%x abs=%x mt_slots=%u\n", n, i, input_board.device[n].types,
            input_board.device[n].abs[0], input_board.device[n].abs[0x2f / 8] & (1u << (0x2f % 8)) ?
            (unsigned)input_board.device[n].axes[0x2f].max + 1 : 0);
        ++input_board.count;
    }
    if (!input_board.count)
        return 0;
    input_pair_init(&input_routes, &input_board);
    if (input_routes.pointer < input_board.count) {
        unsigned i = input_routes.pointer;
        char serial[128];
        size_t n = input_cfg(input_links[i].mmio, 2, 0, serial, sizeof serial);
        input_routes.percent = input_mouse_percent(&input_board.device[i], serial, n);
    }
    LOG("FL_INPUT_ROUTE pointer=%u touch=%u count=%u mouse_pct=%u\n",
        input_routes.pointer, input_routes.touch, input_board.count, input_routes.percent);
    for (unsigned i = 0; i < input_board.count; ++i) {
        const struct vi_caps *d = &input_board.device[i];
        LOG("FL_INPUT_CAP index=%u bus=%x vendor=%x name=%s\n", i, d->id[0], d->id[1], d->name);
    }
    TRY(zx_socket_create(ZX_SOCKET_DATAGRAM, &input_tx, &input_rx));
    size_t bytes;
    TRY(zx_socket_write(input_tx, 0, &input_board, sizeof input_board, &bytes));
    if (bytes != sizeof input_board)
        return -1;
    atomic_store(&input_running, 1);
    if (thrd_create(&input_thread, input_pump, NULL) != thrd_success) {
        atomic_store(&input_running, 0);
        zx_handle_close(input_tx);
        return -1;
    }
    return 0;
}
