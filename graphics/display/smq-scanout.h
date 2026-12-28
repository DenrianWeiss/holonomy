// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Only accept the single full-screen CPU-written layer command sequence.
// Never infer a cache hit from an old descriptor. Carry the VMO over one
// immediately following commit-only batch, as used by HDI 1.5.
static int display_cpu_swap(const struct display_batch *b) {
    const struct display_input *h = &b->input;
    if (b->unknown || !b->mode_valid || b->display != h->display || b->inputs != 1 || b->first != 83 || b->last != 82 ||
        !((b->count == 4 && b->mask == 0xd1000) || (b->count == 5 && b->mask == 0xd1400)) ||
        !h->valid || h->tag != 76 || h->cached || h->fence || (int32_t)h->key < 0 ||
        h->width != FB_WIDTH || h->height != FB_HEIGHT || h->stride != FB_WIDTH * 4 ||
        h->size != FB_BYTES || h->usage_hi || (h->usage & ~0x70bu) || !(h->usage & 2))
        return -1;
    switch (h->format) {
    case 11: case 12: return 1; // NativeBuffer RGBX/RGBA
    case 19: case 20: return 0; // NativeBuffer BGRX/BGRA
    default: return -1;
    }
}
static zx_handle_t display_cpu_frame;
static unsigned display_cpu_order, display_cpu_commit, display_cpu_id, display_cpu_follow;
static unsigned display_cpu_worker, display_cpu_depth, display_cpu_layer, display_cpu_sequence;
static void display_cpu_clear(void) {
    if (display_cpu_frame)
        zx_handle_close(display_cpu_frame);
    display_cpu_frame = display_cpu_commit = display_cpu_follow = display_cpu_worker = 0;
}
static void display_cpu_end(unsigned worker, unsigned depth, int sent) {
    if (!display_cpu_frame || worker != display_cpu_worker || depth != display_cpu_depth)
        return;
    if (!sent || !display_cpu_follow)
        display_cpu_clear();
    else
        display_cpu_commit = display_cpu_worker = 0;
}
static void display_cpu_stage(const struct display_batch *b, const struct received *r,
                              unsigned worker, unsigned depth) {
    // An unpaired validate, including a different display's commit,
    // supersedes the old buffer. It can never present the previous screen.
    if (display_cpu_frame && display_cpu_follow && !display_cpu_worker && !b->unknown && b->mode_valid &&
        (b->attempt || b->force) && b->display == display_cpu_id &&
        b->count == 1 && b->first == 82 &&
        !r->installed && b->words == 8) {
        display_cpu_follow = 0;
        display_cpu_commit = 1;
        display_cpu_worker = worker;
        display_cpu_depth = depth;
        return;
    }
    display_cpu_clear();
    int swap = display_cpu_swap(b);
    if (swap < 0 || r->installed != 1ull + b->input.fds)
        return;
    struct fl_dma *src = NULL;
    for (unsigned i = 0; i < r->installed; ++i) {
        struct fl_dma *d = dma_by_fd(r->fds[i]);
        if (!d || (d->flags & 3) == 1 || d->size != FB_BYTES)
            continue;
        if (src)
            return;
        src = d;
    }
    if (!src || zx_handle_duplicate(src->vmo, ZX_RIGHT_READ | ZX_RIGHT_MAP, &display_cpu_frame))
        display_cpu_frame = 0;
    display_cpu_order = swap;
    display_cpu_id = b->display;
    display_cpu_layer = b->input.layer;
    display_cpu_sequence = b->input.sequence;
    display_cpu_worker = worker;
    display_cpu_depth = depth;
    // The single-pass path can enter SDMA in the layer batch itself.
    display_cpu_commit = b->attempt || b->force;
    // A failed speculative Commit can still enter Validate (0x2a2a4).
    // The forced route returns directly and cannot retain the frame.
    display_cpu_follow = !b->force;
}
extern int fl_scanout_cpu(zx_handle_t vmo, unsigned swap);
// Called under the guest gate on a validated single-pipeline SDMA rejection.
// The commercial response, fences, and every command remain untouched.
void fl_display_cpu_recover(uint64_t layer, unsigned fmt, unsigned worker) {
    if (!display_cpu_frame || !display_cpu_commit || !worker || display_cpu_worker != worker)
        return;
    if (layer == display_cpu_layer && (display_cpu_order ? fmt == 5 || fmt == 6 : fmt == 12 || fmt == 13)) {
        int rc = fl_scanout_cpu(display_cpu_frame, display_cpu_order);
        TRACE("FL_SMQ_SCANOUT cpu=1 rc=%d tid=%u display=%u layer=%u sequence=%u\n",
              rc, worker, display_cpu_id, display_cpu_layer, display_cpu_sequence);
    }
    display_cpu_clear();
}
