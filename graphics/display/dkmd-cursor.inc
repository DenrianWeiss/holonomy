// SPDX-License-Identifier: GPL-2.0-only
// dkmd_dpu.h ARM64 tunnel_layer_data and hardware_cursor_info.
#define FL_TUNNEL_PRESENT 0x4038442au
#define FL_TUNNEL_BIND 0x40384431u
#define FL_TUNNEL_UNBIND 0x40384432u
#define FL_CURSOR_STATS 0xc0184427u
enum { FL_CURSOR_ID = 1001, FL_CURSOR_POS = 1, FL_CURSOR_BUFFER = 2,
       FL_CURSOR_SECURE = 16, FL_CURSOR_RELEASE = 32 };
struct fl_tunnel_data {
    uint64_t id;
    uint32_t high, low;
    int32_t x, y;
    uint32_t index, property;
    int32_t acquire, fd;
    uint64_t point;
    uint16_t width, height;
    uint32_t pad;
};
struct fl_cursor_stats {
    uint32_t cmd;
    int32_t scene;
    uint64_t frames, vsync;
};
_Static_assert(sizeof(struct fl_tunnel_data) == 56 &&
               offsetof(struct fl_tunnel_data, point) == 40 &&
               sizeof(struct fl_cursor_stats) == 24, "DKMD cursor ABI");

// HwcUpdateHardwareCursor passes an IOVA and -1 for both descriptors.
// A synthetic IOVA is a lookup key, never a pointer. Check the live VMO
// identity even when the caller also supplies a descriptor.
static struct fl_dma *fl_cursor_dma(struct fl_cursor_plane *p, const struct fl_tunnel_data *d) {
    uint64_t key = ((uint64_t)d->high << 32) | d->low;
    struct fl_dma *dm = dma_by_fd(d->fd);
    if (!key)
        return dm;
    struct fl_iova_table *table = (void *)((uintptr_t)p + FL_CURSOR_PIXELS);
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    uint64_t koid = fl_iova_lookup(table, key, fl_iova_task(pid));
    if (!koid)
        return NULL;
    if (d->fd >= 0)
        return dm && dm->koid == koid ? dm : NULL;
    // Search only live file descriptions, including Binder imports.
    for (int fd = fd_find(0, 1); fd < MAXFD; fd = fd_find(fd + 1, 1)) {
        dm = dma_by_fd(fd);
        if (dm && dm->koid == koid)
            return dm;
    }
    return NULL;
}

// Snapshot only the nontransparent rectangle, including offscreen pixels
// that a subsequent position-only submission may bring back into view.
// A reused VMO can have changed in place, so always examine its alpha.
static void fl_cursor_snapshot(struct fl_cursor_plane *p, const uint32_t *src,
                               unsigned w, unsigned h) {
    unsigned x0 = w, x1 = 0, y0 = h, y1 = 0;
    for (unsigned y = 0; y < h; ++y) {
        const uint32_t *row = src + y * w;
        uint32_t any = 0;
        for (unsigned x = 0; x < w; ++x)
            any |= row[x];
        if (!(any >> 24))
            continue;
        unsigned left = 0, right = w;
        while (left < x0 && !(row[left] >> 24))
            ++left;
        while (right > x1 && !(row[right - 1] >> 24))
            --right;
        x0 = left;
        x1 = right;
        if (y < y0)
            y0 = y;
        y1 = y + 1;
    }
    p->inset_x = x0;
    p->inset_y = y0;
    p->width = x1 > x0 ? x1 - x0 : 0;
    p->height = y1 > y0 ? y1 - y0 : 0;
    for (unsigned row = 0; row < p->height; ++row)
        memcpy(p->pixels + row * p->width, src + (row + y0) * w + x0, p->width * 4);
}

static int fl_cursor_present(struct fl_cursor_plane *p, const struct fl_tunnel_data *d) {
    if (d->property & FL_CURSOR_SECURE)
        return -13;
    if (d->property & ~63u)
        return -95;
    if (!(d->property & FL_CURSOR_POS) && !p->active)
        return -22;
    int update = (d->property & FL_CURSOR_BUFFER) || d->high || d->low;
    if (!update && !p->active)
        return -22;
    if (d->acquire >= 0) {
        int ready = fl_fence_acquire_ready(d->acquire);
        if (ready <= 0)
            return ready ? ready : -EAGAIN;
    }
    unsigned w = d->width, h = d->height;
    size_t bytes = (size_t)w * h * 4;
    uintptr_t src = 0;
    if (update) {
        if (!w || !h || w > FL_CURSOR_SIDE || h > FL_CURSOR_SIDE)
            return -22;
        struct fl_dma *dm = fl_cursor_dma(p, d);
        if (!dm)
            return -9;
        if ((dm->flags & 3) == 1)
            return -13;
        if (bytes > dm->size)
            return -22;
        if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ, 0, dm->vmo, 0, bytes, &src))
            return -12;
    }
    int fence = -1;
    if (d->point || (d->property & FL_CURSOR_RELEASE)) {
        fence = d->point ? fl_fence_present_begin(d->point) : -22;
        if (fence < 0) {
            if (update)
                zx_vmar_unmap(zx_vmar_root_self(), src, bytes);
            return fence;
        }
    }
    if (update) {
        fl_cursor_snapshot(p, (const uint32_t *)src, w, h);
        zx_vmar_unmap(zx_vmar_root_self(), src, bytes);
    }
    if (d->property & FL_CURSOR_POS) {
        p->x = d->x;
        p->y = d->y;
    }
    p->active = 1;
    p->slot = d->index;
    ++p->serial;
    if (p->stats)
        ++p->frames;
    if (fence >= 0)
        fl_fence_present_end(fence, 1);
    return 0;
}

static int fl_cursor_command(struct fl_cursor_plane *p, unsigned cmd, uintptr_t arg) {
    if (cmd == FL_CURSOR_STATS) {
        struct fl_cursor_stats s;
        if (__arch_copy_from_user(&s, (void *)arg, sizeof s))
            return -14;
        uint32_t now = __atomic_load_n(&p->vsync, __ATOMIC_ACQUIRE);
        if (s.cmd == 1) {
            p->stats = 1;
            p->baseline = now;
            p->frames = 0;
        } else if (s.cmd == 2) {
            if (p->stats)
                p->baseline = now - p->baseline;
            p->stats = 0;
        } else if (s.cmd == 3) {
            uint32_t ticks = p->stats ? now - p->baseline : p->baseline;
            if (!s.frames || !s.vsync)
                return -22;
            if (copyout(s.frames, &p->frames, sizeof p->frames) < 0 ||
                copyout(s.vsync, &ticks, sizeof ticks) < 0)
                return -14;
        } else
            return -22;
        return 0;
    }
    struct fl_tunnel_data d;
    if (__arch_copy_from_user(&d, (void *)arg, sizeof d))
        return -14;
    if (d.index >= 3)
        return -22;
    if ((p->bound || p->active) && p->slot != d.index)
        return -16;
    if (d.id != FL_CURSOR_ID && d.id != UINT64_MAX)
        return -95;
    if (cmd == FL_TUNNEL_UNBIND || d.id == UINT64_MAX) {
        if (cmd == FL_TUNNEL_BIND)
            return -22;
        if (cmd == FL_TUNNEL_UNBIND)
            p->bound = 0;
        p->active = 0;
        ++p->serial;
        return 0;
    }
    if (cmd == FL_TUNNEL_BIND) {
        p->bound = 1;
        p->slot = d.index;
        return 0;
    }
    int rc = fl_cursor_present(p, &d);
    static unsigned count;
    if (++count <= 4 || !(count % 1024) || (rc && count <= 32)) {
        char line[160];
        snprintf(line, sizeof line, "FL_CURSOR n=%u slot=%u prop=%x size=%ux%u iova=%u fd=%d rc=%d key=%x/%x\n",
                 count, d.index, d.property, d.width, d.height, !!(d.high || d.low), d.fd, rc, d.high, d.low);
        zx_debug_write(line, strlen(line));
    }
    return rc;
}

static int fl_cursor_ioctl(unsigned cmd, uintptr_t arg) {
    if (!fl_dpu_has_cursor(guest_fb))
        return -95;
    uintptr_t addr;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, guest_fb,
                    FL_CURSOR_OFFSET, FL_CURSOR_STORAGE, &addr))
        return -12;
    struct fl_cursor_plane *p = (void *)addr;
    int rc = -EAGAIN;
    if (fl_cursor_lock(p)) {
        rc = fl_cursor_command(p, cmd, arg);
        fl_cursor_unlock(p);
    }
    zx_vmar_unmap(zx_vmar_root_self(), addr, FL_CURSOR_STORAGE);
    return rc;
}
