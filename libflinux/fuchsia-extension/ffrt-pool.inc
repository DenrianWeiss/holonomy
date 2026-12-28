// SPDX-License-Identifier: GPL-2.0-only
// Read-only diagnostics for the commercial libffrt.so SimpleAllocator.
// Never take a guest mutex: the owning thread may be the faulting thread.
struct ffrt_pool {
    uint32_t lock, pad;
    uintptr_t begin, end, limit, secondary[5], stride, slab, count;
};
_Static_assert(sizeof(struct ffrt_pool) == 96, "ARM64 SimpleAllocator prefix");
struct ffrt_sample {
    struct ffrt_pool pool;
    unsigned zero, foreign, duplicate;
    const char *tail, *past;
};

static int ffrt_signature(uintptr_t image) {
    // Storage callback and the pop that moves end and decrements count.
    static const uint32_t call[] = {0xf9400008, 0xd63f0100, 0x9101b000};
    static const uint32_t pop[] = {0xf85f8d34, 0xf9000a69, 0xf9002e68};
    uint32_t words[3];
    return !ffrt_read(words, image + 0x2ea14, sizeof words) && !memcmp(call, words, sizeof call) &&
           !ffrt_read(words, image + 0x2be94, sizeof words) && !memcmp(pop, words, sizeof pop);
}

static const char *ffrt_sample_pool(uintptr_t addr, unsigned stride, struct ffrt_sample *s) {
    *s = (struct ffrt_sample){.tail = "-", .past = "-"};
    struct ffrt_pool *p = &s->pool, after;
    if (ffrt_read(p, addr, sizeof *p))
        return "unreadable";
    if (p->lock)
        return "busy";
    if (!p->slab && !p->begin && !p->end && !p->limit && !p->count)
        return "unused";
    // Both CPU variants use 608-byte elements and QueueTask uses 632.
    // At most 53 live pointers plus one possible stale slot.
    uintptr_t slots[54];
    if (!p->slab || p->slab > UINTPTR_MAX - 32768 || p->stride != stride ||
        (stride != 608 && stride != 632) || !p->begin || ((p->begin | p->end | p->limit) & 7) ||
        p->end < p->begin || p->limit < p->end || p->count > 32768 / stride ||
        p->end - p->begin != p->count * 8)
        return "layout";
    // Alloc pops without clearing. end[0] can be the last result, but only
    // when there was no intervening mutation. Never count it as live.
    unsigned n = p->count + (p->end < p->limit);
    if (n && ffrt_read(slots, p->begin, n * sizeof *slots))
        return "slots-unreadable";
    if (ffrt_read(&after, addr, sizeof after) || memcmp(p, &after, sizeof after))
        return "changed";
    uint64_t seen = 0;
    for (unsigned i = 0; i < n; ++i) {
        uintptr_t off = slots[i] - p->slab;
        int valid = off < stride * (32768 / stride) && !(off % stride);
        const char *kind = !slots[i] ? "null" : valid ? "slab" : "foreign";
        if (i == p->count) {
            s->past = kind;
            break;
        }
        s->tail = kind;
        if (!slots[i])
            ++s->zero;
        else if (!valid)
            ++s->foreign;
        else {
            uint64_t bit = UINT64_C(1) << (off / stride);
            s->duplicate += !!(seen & bit);
            seen |= bit;
        }
    }
    return "sampled";
}
