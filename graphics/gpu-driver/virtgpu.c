// SPDX-License-Identifier: MIT
// QEMU ARM virt, little endian modern virtio-mmio. Single outstanding command.
// The launcher owns both PMTs and the control queue for the life of the VM.
// Only the scanout VMO, never its device address or the queue, enters the guest.
#include "pacing.h"
#include <stdio.h>
#include <string.h>
#include <threads.h>
#include <stdatomic.h>
#include "scanout-damage.h"
#include <zircon/process.h>
#include <zircon/syscalls.h>

#define REG(n) regs[(n) / 4]
#define BARRIER() __asm__ volatile("dmb sy" ::: "memory")
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        int rc_ = (x);                                                                             \
        if (rc_)                                                                                   \
            return rc_;                                                                            \
    } while (0)
#define LOG(...)                                                                                   \
    do {                                                                                           \
        char msg[144];                                                                             \
        snprintf(msg, sizeof msg, __VA_ARGS__);                                                    \
        zx_debug_write(msg, strlen(msg));                                                          \
    } while (0)

struct descriptor {
    uint64_t address;
    uint32_t size;
    uint16_t flags, next;
};
struct control {
    struct descriptor desc[8];
    uint16_t avail_flags, avail, ring[8], reserved[2];
    uint16_t used_flags, used;
    struct {
        uint32_t id, bytes;
    } result[8];
    uint32_t cmd[16], reply[264];
};
_Static_assert(sizeof(struct control) <= 4096, "one queue page");
_Static_assert(offsetof(struct control, used_flags) % 4 == 0, "used alignment");
static volatile struct control *queue;
static volatile uint32_t *regs;
static zx_paddr_t base;
static zx_handle_t ring_pin, pixel_pin;
zx_handle_t guest_fb;

static void set_address(unsigned offset, size_t field) {
    zx_paddr_t addr = base + field;
    REG(offset) = addr;
    REG(offset + 4) = addr >> 32;
}

// All requests begin with the six-word virtio_gpu_ctrl_hdr.
static int submit(uint32_t type, const uint32_t *payload, size_t words, uint32_t response,
                  size_t bytes) {
    volatile struct control *q = queue;
    if (words > 10 || bytes > sizeof q->reply)
        return -22;
    q->cmd[0] = type;
    for (size_t i = 0; i < words; i++)
        q->cmd[6 + i] = payload[i];
    q->reply[0] = 0;
    q->desc[0] = (struct descriptor){base + offsetof(struct control, cmd), 24 + 4 * words, 1, 1};
    q->desc[1] = (struct descriptor){base + offsetof(struct control, reply), bytes, 2, 0};
    uint16_t index = q->avail;
    q->ring[index % 8] = 0;
    BARRIER();
    q->avail = (uint16_t)(index + 1);
    BARRIER();
    REG(0x50) = 0;
    zx_time_t until = zx_deadline_after(2000000000L);
    while (q->used == index) {
        if (zx_clock_get_monotonic() >= until)
            return -110;
        zx_nanosleep(zx_deadline_after(50000));
    }
    BARRIER();
    REG(0x64) = REG(0x60);
    if (q->used != (uint16_t)(index + 1) || q->result[index % 8].id ||
        q->result[index % 8].bytes != bytes || q->reply[0] != response) {
        LOG("FL_GPU command=%x response=%x bytes=%u\n", type, q->reply[0],
            q->result[index % 8].bytes);
        return -5;
    }
    return 0;
}

// The 512x512 DKMD cursor exceeds the 64x64 VirtIO cursor protocol. Use
// an independent, non-guest backing segment on the 2D resource instead.
// TRANSFER_TO_HOST_2D takes a byte offset in the backing iov and uses
// resource pitch. Only the host image is modified; primary stays intact.
static zx_handle_t cursor_pin;
static uint32_t *primary, *tile;
static struct fl_cursor_plane *cursor;
static struct fl_cursor_rect previous;
static unsigned cursor_serial, cursor_moves;

static void cursor_cleanup(void) {
    if (primary)
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)primary, FL_SCANOUT_BYTES);
    if (tile)
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)tile, FL_CURSOR_SCRATCH);
    primary = tile = NULL;
    cursor = NULL;
}

static int cursor_alloc(zx_handle_t bti, zx_handle_t fb, zx_paddr_t *address) {
    zx_handle_t scratch;
    CHECK(zx_vmo_create_contiguous(bti, FL_CURSOR_SCRATCH, 0, &scratch));
    uintptr_t ptr;
    int rc = zx_vmar_map(zx_vmar_root_self(), 3, 0, fb, 0, FL_SCANOUT_BYTES, &ptr);
    if (!rc) {
        primary = (uint32_t *)ptr;
        rc = zx_vmar_map(zx_vmar_root_self(), 3, 0, scratch, 0, FL_CURSOR_SCRATCH, &ptr);
    }
    if (!rc) {
        tile = (uint32_t *)ptr;
        rc = zx_bti_pin(bti, ZX_BTI_PERM_READ | ZX_BTI_CONTIGUOUS, scratch, 0,
                        FL_CURSOR_SCRATCH, address, 1, &cursor_pin);
    }
    zx_handle_close(scratch);
    if (rc)
        cursor_cleanup();
    return rc;
}

static int transfer_rect(struct fl_cursor_rect r, unsigned offset) {
    const uint32_t transfer[] = {r.x, r.y, r.w, r.h, offset, 0, 1, 0};
    return submit(0x105, transfer, 8, 0x1100, 24);
}

static int flush_rect(struct fl_cursor_rect r) {
    const uint32_t flush[] = {r.x, r.y, r.w, r.h, 1, 0};
    return submit(0x104, flush, 6, 0x1100, 24);
}

static int update_scanout(int full, const struct fl_cursor_rect *damage) {
    struct fl_cursor_rect screen = {0, 0, FB_WIDTH, FB_HEIGHT};
    struct fl_cursor_rect next = previous;
    if (cursor && fl_cursor_lock(cursor)) {
        unsigned serial = cursor->serial;
        if (!full && cursor_serial == serial) {
            fl_cursor_unlock(cursor);
            return 0;
        }
        next = fl_cursor_render(cursor, primary, tile);
        fl_cursor_unlock(cursor);
        if (cursor_serial != serial)
            ++cursor_moves;
        cursor_serial = serial;
    } else if (!full)
        return 0;
    // A cursor plane overlays the primary. Restore its previous footprint
    // with a full transfer unless both frames have no cursor.
    if (full && damage && !previous.w && !next.w) {
        screen = *damage;
        if (!screen.w) return 0;
    }
    if (full)
        CHECK(transfer_rect(screen, (screen.y * FB_WIDTH + screen.x) * 4));
    else if (previous.w)
        CHECK(transfer_rect(previous, (previous.y * FB_WIDTH + previous.x) * 4));
    if (next.w)
        CHECK(transfer_rect(next, FB_BYTES));
    // Flush only after both transfers so overlapping moves do not flicker.
    if (full)
        CHECK(flush_rect(screen));
    else {
        if (previous.w)
            CHECK(flush_rect(previous));
        if (next.w)
            CHECK(flush_rect(next));
    }
    previous = next;
    return 0;
}

static int present(uint32_t id) {
    const uint32_t transfer[] = {0, 0, FB_WIDTH, FB_HEIGHT, 0, 0, id, 0};
    const uint32_t flush[] = {0, 0, FB_WIDTH, FB_HEIGHT, id, 0};
    CHECK(submit(0x105, transfer, 8, 0x1100, 24));
    return submit(0x104, flush, 6, 0x1100, 24);
}

struct scan_cost {
    uint64_t total, peak;
    unsigned samples;
};

static void sample_cost(struct scan_cost *cost, zx_time_t begin) {
    uint64_t ns = zx_clock_get_monotonic() - begin;
    cost->total += ns;
    if (ns > cost->peak)
        cost->peak = ns;
    ++cost->samples;
}

static unsigned mean_us(struct scan_cost cost) {
    return cost.samples ? (unsigned)(cost.total / cost.samples / 1000) : 0;
}

#if FL_HOST_DISPLAY
#include "host-present.h"
#endif
static thrd_t worker;
static atomic_int stopping;
static int panel_tick(zx_time_t *next, uint32_t off, struct scan_cost *cost) {
    zx_time_t begin = zx_clock_get_monotonic();
    if (begin < *next)
        return 0;
    *next = fb_next_refresh(guest_fb, *next);
    if (off)
        return 0;
    int rc = fb_vsync_publish(guest_fb);
    if (!rc && cursor)
        __atomic_fetch_add(&cursor->vsync, 1, __ATOMIC_RELEASE);
    sample_cost(cost, begin);
    return rc;
}

static int refresh(void *unused) {
    zx_time_t deadline = zx_clock_get_monotonic();
    uint32_t off = 0, last_frame = 0;
    unsigned transfers = 0, reused = 0;
    zx_time_t window = deadline;
    unsigned presented = 0, previous_moves = 0;
    struct scan_cost upload = {0}, vsync = {0};
    (void)unused;
    zx_time_t next = fb_next_refresh(guest_fb, deadline);
    for (;;) {
#if FL_HOST_DISPLAY
        // Clear before reading the frame counter, so a racing publication
        // either participates in this transfer or remains signaled.
        zx_status_t wake = zx_object_wait_one(guest_fb, FB_READY_SIGNAL, next, NULL);
        if (!wake)
            zx_object_signal(guest_fb, FB_READY_SIGNAL, 0);
        else if (wake != ZX_ERR_TIMED_OUT)
            zx_nanosleep(next);
#else
        zx_nanosleep(next);
#endif
        if (atomic_load(&stopping))
            return 0;
        uint32_t requested;
        int rc = fb_power_word(guest_fb, 4, &requested);
        // Latch the already completed scanout at the panel boundary
        // before starting another synchronous host transfer. Do not
        // advertise the pending frame, or tick across a power transition.
        int served = 0;
#if FL_HOST_DISPLAY
        if (!rc && !requested && !off && zx_clock_get_monotonic() >= next) {
            rc = panel_tick(&next, off, &vsync);
            served = 1;
        }
#endif
        uint32_t frame = 0, direct = 0;
        if (!rc && !requested)
            rc = fb_power_word(guest_fb, FB_FRAME_COUNT, &frame);
        if (!rc && !requested)
            rc = fb_power_word(guest_fb, FB_DIRECT, &direct);
        const struct fl_cursor_rect *damage = NULL;
        int transfer = fb_needs_transfer(last_frame, frame, off, direct);
#if FL_HOST_DISPLAY
        struct fl_cursor_rect dirty;
        uint32_t expected = 0;
        if (!rc && !off && !requested && !direct && transfer && frame && host_visible && frame == last_frame+1u) {
            struct fl_host_selection current;
            if (!zx_vmo_read(guest_fb,&current,FB_BYTES+FL_HOST_CURRENT,sizeof current) &&
                current.image.frame == frame && current.image.koid && current.image.token) {
                struct fl_host_damage d = current.damage;
                if (fl_host_damage_valid(d,host_visible,FB_WIDTH,FB_HEIGHT)) {
                    dirty = (struct fl_cursor_rect){d.left,d.top,d.right-d.left,d.bottom-d.top};
                    expected = current.image.token;
                }
                if (fl_host_reuse(current,host_visible,last_frame,frame)) {
                    static unsigned skipped;
                    last_frame = frame;
                    transfer = 0;
                    ++skipped;
                    if (!(skipped & (skipped-1)))
                        LOG("FL_IO_REUSE n=%u frame=%u token=%u\n",skipped,frame,host_visible);
                }
            }
        }
#endif
        if (!rc && requested != off) {
            // Resource zero disables scanout without destroying the guest
            // framebuffer. Reattach the same resource when the panel wakes.
            uint32_t output[] = {0, 0, requested ? 0 : FB_WIDTH,
                                 requested ? 0 : FB_HEIGHT, 0, requested ? 0 : 1};
            rc = submit(0x103, output, 6, 0x1100, 24);
            if (!rc) {
                if (off != requested)
                    LOG("FL_SCANOUT_STATE enabled=%u resource=%u ms=%ld\n",
                        requested ? 0u : 1u, requested ? 0u : 1u,
                        (long)(zx_clock_get_monotonic() / 1000000));
                off = requested;
#if FL_HOST_DISPLAY
                if (off) host_present(0);
#endif
                rc = fb_power_applied(guest_fb, off);
            }
        }
        if (!rc && !off && (transfer || (cursor && __atomic_load_n(&cursor->serial, __ATOMIC_ACQUIRE) != cursor_serial))) {
            zx_time_t begin = zx_clock_get_monotonic();
#if FL_HOST_DISPLAY
            if (transfer) {
                host_present(direct ? 0 : frame);
                if (expected && expected == host_visible && !previous.w &&
                    (!cursor || !__atomic_load_n(&cursor->active,__ATOMIC_ACQUIRE)))
                    damage = &dirty;
            }
#endif
            rc = update_scanout(transfer, damage);
            sample_cost(&upload, begin);
            if (!rc) {
                if (frame != last_frame && frame <= 8192) {
                    zx_time_t end = zx_clock_get_monotonic();
                    LOG("FL_SCAN_FRAME id=%u end=%ld upload=%ld delta=%u pixels=%u\n",
                        frame, (long)(end / 1000), (long)((end - begin) / 1000),
                        frame - last_frame, damage ? damage->w * damage->h : FB_WIDTH * FB_HEIGHT);
                }
                presented += frame != last_frame;
                last_frame = frame;
                ++transfers;
            }
        } else if (!rc && !off) {
            ++reused;
        }
        // A transfer which began before the tick can cross it. Coalesce
        // missed periods, without issuing catch-up signals in a burst.
        if (!served && !rc)
            rc = panel_tick(&next, off, &vsync);
        // A vsync tick or a cursor-only upload is not a new client frame.
        zx_time_t now = zx_clock_get_monotonic();
        if (now - window >= 1000000000LL) {
            if (presented || cursor_moves != previous_moves)
                LOG("FL_PRESENT_RATE ms=%ld elapsed_us=%ld frames=%u cursor=%u frame=%u\n",
                    (long)(now / 1000000), (long)((now - window) / 1000),
                    presented, cursor_moves - previous_moves, last_frame);
            window = now;
            presented = 0;
            previous_moves = cursor_moves;
        }
        if (!rc && !off && vsync.samples == 1800) {
            LOG("FL_SCANOUT_COST transfers=%u reused=%u frame=%u direct=%u hz=%u cursor=%u\n",
                transfers, reused, frame, direct, fb_refresh_hz(guest_fb), cursor_moves);
            LOG("FL_SCANOUT_US n_upload=%u upload=%u/%u vsync=%u/%u\n",
                upload.samples,
                mean_us(upload), (unsigned)(upload.peak / 1000),
                mean_us(vsync), (unsigned)(vsync.peak / 1000));
            upload = vsync = (struct scan_cost){0};
        }
        if (rc) {
            LOG("FL_ERROR virtgpu refresh rc=%d\n", rc);
            return rc;
        }
    }
}

int fl_virtgpu_start(volatile uint32_t *mmio, zx_handle_t bti, uint32_t features) {
    if (regs)
        return -16;
    regs = mmio;
    REG(0x70) = 3;
    REG(0x14) = 1;
    if (!(REG(0x10) & 1))
        return -95;
    REG(0x24) = 1;
    REG(0x20) = 1; // VERSION_1
    REG(0x24) = 0;
    REG(0x20) = features & 3; // VIRGL capset discovery and VIRTIO_GPU_F_EDID
    REG(0x70) = 11;
    if (!(REG(0x70) & 8))
        return -95;
    REG(0x30) = 0;
    if (REG(0x34) < 8 || REG(0x44))
        return -95;
    REG(0x38) = 8;
    zx_handle_t ring, fb;
    uintptr_t ptr;
    CHECK(zx_vmo_create_contiguous(bti, 4096, 0, &ring));
    CHECK(zx_vmar_map(zx_vmar_root_self(), 3, 0, ring, 0, 4096, &ptr));
    CHECK(zx_bti_pin(bti, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE | ZX_BTI_CONTIGUOUS, ring, 0, 4096,
                     &base, 1, &ring_pin));
    zx_handle_close(ring);
    queue = (void *)ptr;
    queue->avail_flags = 1;
    set_address(0x80, 0);
    set_address(0x90, offsetof(struct control, avail_flags));
    set_address(0xa0, offsetof(struct control, used_flags));
    BARRIER();
    REG(0x44) = 1;
    REG(0x70) = 15;
    CHECK(submit(0x100, NULL, 0, 0x1101, 24 + 16 * 24));
    if (!queue->reply[10])
        return -19;
    LOG("FL_GPU display0=%ux%u enabled=%u\n", queue->reply[8], queue->reply[9], queue->reply[10]);
    uint32_t caps = REG(0x10c);
    if (caps > 64)
        return -75;
    for (uint32_t i = 0; i < caps && (features & 1); i++) {
        uint32_t query[] = {i, 0};
        CHECK(submit(0x108, query, 2, 0x1102, 40));
        LOG("FL_GPU capset=%u version=%u size=%u\n", queue->reply[6], queue->reply[7],
            queue->reply[8]);
    }
    zx_paddr_t pixels;
    CHECK(zx_vmo_create_contiguous(bti, FL_SCANOUT_BYTES, 0, &fb));
    if (features & 2) {
        const uint32_t query[] = {0, 0};
        CHECK(submit(0x10a, query, 2, 0x1104, sizeof queue->reply));
        uint8_t data[1024];
        memcpy(data, (const void *)&queue->reply[8], sizeof data);
        uint32_t length = fb_edid_length(data, queue->reply[6]);
        if (length) {
            CHECK(zx_vmo_write(fb, data, FB_BYTES + FB_EDID_DATA, length));
            CHECK(zx_vmo_write(fb, &length, FB_BYTES + FB_EDID_LENGTH, sizeof length));
        }
        LOG("FL_GPU edid bytes=%u usable=%u\n", queue->reply[6], length);
    }
    CHECK(zx_bti_pin(bti, ZX_BTI_PERM_READ | ZX_BTI_CONTIGUOUS, fb, 0, FB_BYTES, &pixels, 1,
                     &pixel_pin));
    // Resource 1, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM.
    const uint32_t create[] = {1, 2, FB_WIDTH, FB_HEIGHT};
    zx_paddr_t scratch = 0;
    int capability = cursor_alloc(bti, fb, &scratch);
    uint32_t attach[] = {1, capability ? 1 : 2, (uint32_t)pixels, (uint32_t)(pixels >> 32),
                         FB_BYTES, 0, (uint32_t)scratch, (uint32_t)(scratch >> 32),
                         FL_CURSOR_SCRATCH, 0};
    const uint32_t scanout[] = {0, 0, FB_WIDTH, FB_HEIGHT, 0, 1};
    CHECK(submit(0x101, create, 4, 0x1100, 24));
    if (!capability) {
        capability = submit(0x106, attach, 10, 0x1100, 24);
        if (capability == -110)
            return capability;
    }
    if (capability) {
        attach[1] = 1;
        CHECK(submit(0x106, attach, 6, 0x1100, 24));
    }
    CHECK(submit(0x103, scanout, 6, 0x1100, 24));
    if (!capability) {
        capability = transfer_rect((struct fl_cursor_rect){0, 0, 1, 1}, FB_BYTES);
        if (capability == -110)
            return capability;
    }
    CHECK(present(1));
    if (!capability) {
        cursor = (struct fl_cursor_plane *)((uintptr_t)primary + FL_CURSOR_OFFSET);
        const uint32_t magic = FL_CURSOR_MAGIC;
        CHECK(zx_vmo_write(fb, &magic, FB_BYTES + FL_CURSOR_CAP, sizeof magic));
    }
    LOG("FL_CURSOR_BACKEND plane=%u tile_bytes=%u probe=%d\n", !!cursor,
        tile ? FL_CURSOR_SCRATCH : 0, capability);
    // The host controls the physical backlight. Keep the guest's requested
    // level in the control page, separate from scanout and screenshots.
    const uint32_t enabled = 1;
    CHECK(zx_vmo_write(fb, &enabled, FB_BYTES + 16, sizeof enabled));
    uint64_t capacity = 0;
    CHECK(zx_vmo_get_size(fb, &capacity));
    LOG("FL_GPU backing=%u pixels=%u stride=%u scratch=%u backlight=host present=ok\n",
        (unsigned)capacity, FB_BYTES, FB_WIDTH * 4, tile ? FL_CURSOR_SCRATCH : 0);
    CHECK(zx_handle_replace(fb,
                            ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP | ZX_RIGHT_DUPLICATE |
                                ZX_RIGHT_TRANSFER | ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_WAIT | ZX_RIGHT_SIGNAL,
                            &guest_fb));
#if FL_HOST_DISPLAY && defined(FL_PANEL_BOOT_HZ)
    // The display HAL queries modes before LCDKit sends its first safe
    // rate. Start the actual software clock before publishing the panel.
    CHECK(fb_set_floor(guest_fb, FL_PANEL_BOOT_HZ));
    LOG("FL_PANEL_BOOT hz=%u\n", fb_refresh_hz(guest_fb));
#endif
    if (thrd_create(&worker, refresh, NULL) != thrd_success)
        return -12;
    LOG("FL_DISPLAY scanout " FB_TAG " XRGB8888 virtio-gpu 2D\n");
    return 0;
}

// Stop submissions and wait for the device to relinquish the backing pages.
int fl_virtgpu_stop(void) {
    atomic_store(&stopping, 1);
    int rc = 0;
    if (thrd_join(worker, &rc) != thrd_success)
        return -1;
    // The worker is joined, but a device that still owns DMA must not be unpinned.
    if (regs) {
        REG(0x70) = 0;
        BARRIER();
        zx_time_t deadline = zx_deadline_after(1000000000L);
        while (REG(0x70))
            if (zx_clock_get_monotonic() >= deadline)
                return ZX_ERR_TIMED_OUT;
    }
    int first = 0;
    if (cursor_pin) {
        first = zx_pmt_unpin(cursor_pin);
        if (!first)
            cursor_pin = 0;
    }
    cursor_cleanup();
    if (pixel_pin) {
        int prc = zx_pmt_unpin(pixel_pin);
        if (prc) {
            if (!first)
                first = prc;
        } else {
            pixel_pin = 0;
        }
    }
    if (ring_pin) {
        int rrc = zx_pmt_unpin(ring_pin);
        if (rrc) {
            if (!first)
                first = rrc;
        } else {
            ring_pin = 0;
        }
    }
    if (first)
        return first;
    return rc;
}
