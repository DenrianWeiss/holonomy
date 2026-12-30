// SPDX-License-Identifier: GPL-2.0-only
// Metadata only. Live FDs, rights, acquire fences and extents are checked
// again at Present. Never keep a guest handle or assume an FD number persists.
struct plane_slot { struct fl_plane p; uint64_t buffers[8]; unsigned next; };
static struct plane_slot plane_slots[32];
static void plane_reset(void) { memset(plane_slots,0,sizeof plane_slots); }
static struct plane_slot *plane_slot(unsigned id) {
    struct plane_slot *s=&plane_slots[id%32];
    if (!s->p.fields || s->p.id!=id) {
        memset(s,0,sizeof *s);
        s->p=(struct fl_plane){.id=id,.opacity=255,.premul=1,.blend=3};
    }
    return s;
}
static void plane_stage(const struct display_batch *b,const struct received *r) {
    for (unsigned j=0;j<b->plane_count;j++) {
        const struct fl_plane *v=b->planes+j;
        struct fl_plane *p=&plane_slot(v->id)->p;
        if (v->fields&1) p->opacity=v->opacity;
        if (v->fields&2) p->dest=v->dest;
        if (v->fields&4) p->crop=v->crop;
        if (v->fields&8) p->z=v->z;
        if (v->fields&16) p->premul=v->premul;
        if (v->fields&32) p->transform=v->transform;
        if (v->fields&1024) p->blend=v->blend;
        p->fields|=v->fields;
    }
    const struct display_input *h=&b->input;
    if (!h->valid || h->display || h->tag!=76 || h->cached || !h->size) return;
    struct plane_slot *slot=plane_slot(h->layer);
    struct fl_dma *match=NULL;
    for (unsigned i=0;i<r->installed;i++) {
        struct fl_dma *d=dma_by_fd(r->fds[i]);
        if (!d || !d->koid || d->size<h->size || d->size-h->size>=4096) continue;
        if (match && match->koid!=d->koid) return;
        match=d;
    }
    if (!match) return;
    struct fl_plane *p=&slot->p;
    if (p->width!=h->width || p->height!=h->height || p->stride!=h->stride)
        memset(slot->buffers,0,sizeof slot->buffers);
    p->width=h->width; p->height=h->height; p->stride=h->stride;
    p->fields |= 1u<<16;
    if (!(p->fields&4)) p->crop=(struct fl_rect32){0,0,h->width,h->height};
    for (unsigned i=0;i<32;i++)
        for (unsigned j=0;j<8;j++)
            if (plane_slots[i].buffers[j]==match->koid) plane_slots[i].buffers[j]=0;
    slot->buffers[slot->next++%8]=match->koid;
    static unsigned samples;
    if (h->width!=FB_WIDTH && ++samples<=24)
        TRACE("FL_PLANE id=%u size=%ux%u dest=%d,%d,%d,%d crop=%d,%d,%d,%d z=%u blend=%u opacity=%u premul=%u transform=%u fields=%x\n",
              p->id,p->width,p->height,p->dest.x,p->dest.y,p->dest.w,p->dest.h,
              p->crop.x,p->crop.y,p->crop.w,p->crop.h,p->z,p->blend,p->opacity,p->premul,p->transform,p->fields);
}
int fl_plane_lookup(uint64_t koid, struct fl_plane *out) {
    if (koid)
        for (unsigned i=0;i<32;i++)
            for (unsigned j=0;j<8;j++)
                if (plane_slots[i].buffers[j]==koid && (plane_slots[i].p.fields&2)) {
                    *out=plane_slots[i].p;
                    out->koid=koid;
                    return 1;
                }
    return 0;
}
