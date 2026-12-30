// SPDX-License-Identifier: GPL-2.0-only
// OHOS hdi_smq_meta.h uses two uint64_t element cursors, then a sync word,
// then int32_t data aligned to 8 bytes. No pointer updates or wake-ups here.
// CommandDataUnpacker::BeginSection reads magic, tag, total section bytes.
// DisplayComposerService 1.5, UnpackLayerBuffer / UnpackDisplayClientBuffer.
// A null handle is a cache reference. The FD fields are HDF lookup keys,
// not guest descriptors or guaranteed positional indices.
// SharedMemQueueMeta<int32_t>::Marshalling writes the FD object, uint64
// element count and uint32 type. The page-aligned ashmem length includes
// unused padding. Neither endpoint advances into that padding.
static size_t display_ring_bytes(const void *body, size_t length, uint64_t fd_offset,
                                 size_t backing) {
    if (fd_offset > length || length - fd_offset != 24 + 8 + 4 || fd_offset % 4)
        return 0;
    const unsigned char *meta = (const unsigned char *)body + fd_offset + 24;
    uint64_t count;
    uint32_t type;
    memcpy(&count, meta, sizeof count);
    memcpy(&type, meta + 8, sizeof type);
    // Only the synchronized queue publishes both cursors in the VMO.
    if (type != 1 || !count || count > UINT16_MAX)
        return 0;
    size_t bytes = 24 + (count + 1) * 4;
    return bytes <= backing ? bytes : 0;
}
struct display_input {
    uint32_t fds, ints, key, width, stride, height, size, format, usage, usage_hi;
    uint32_t display, layer, sequence;
    unsigned tag, cached, fence, address, valid;
};
#include "../display/dual-plane.h"
struct display_batch {
    struct fl_plane planes[4];
    unsigned plane_count;
    struct display_input input;
    unsigned inputs;
    uint32_t count, mask, first, last, words;
    int commit, fence;
    unsigned has_commit, section_bytes;
    uint32_t display, attempt, force;
    unsigned requests, mode_valid;
    uint32_t changed, flush;
    unsigned validated;
    unsigned choices;
    struct { uint32_t layer, type; } choice[4];
    uint32_t read_pos, write_pos;
    unsigned unknown;
};
static int display_word(zx_handle_t vmo, size_t capacity, size_t at, uint32_t *value) {
    return zx_vmo_read(vmo, value, 24 + 4 * (at % capacity), sizeof *value);
}
static int display_unpack(zx_handle_t vmo, size_t cap, size_t at, size_t words,
                          unsigned tag, struct display_input *out) {
    size_t skip = tag == 76 ? 5 : 4; // section header, display, optional layer
    struct display_input h = {.tag = tag};
    if (words < skip || display_word(vmo, cap, at + 3, &h.display) ||
        (tag == 76 && display_word(vmo, cap, at + 4, &h.layer)))
        return -1;
    at += skip;
    if (words < skip + 4 || display_word(vmo, cap, at, &h.fds) ||
        display_word(vmo, cap, at + 1, &h.ints))
        return -1;
    words -= skip;
    size_t tail = 2;
    h.cached = h.fds == UINT32_MAX && h.ints == UINT32_MAX;
    if (!h.cached) {
        tail = 12ull + h.fds + h.ints;
        if (tail + 2 > words)
            return -1;
        uint32_t *fields[] = {&h.key, &h.width, &h.stride, &h.height, &h.size, &h.format,
                              &h.usage, &h.usage_hi};
        for (unsigned i = 0; i < 8; i++)
            if (display_word(vmo, cap, at + 2 + i, fields[i]))
                return -1;
        // The ARM64 BufferHandle reserve starts at byte 56. Only report
        // presence of the split PrivHandle address, never either value.
        if (h.fds <= 22 && h.fds + h.ints >= 64) {
            uint32_t lo, hi;
            if (display_word(vmo, cap, at + 12 + 22, &lo) ||
                display_word(vmo, cap, at + 12 + 63, &hi))
                return -1;
            h.address = !!(lo | hi);
        }
    }
    uint32_t fence;
    if (display_word(vmo, cap, at + tail, &h.sequence) ||
        display_word(vmo, cap, at + tail + 1, &fence))
        return -1;
    h.fence = (int32_t)fence >= 0;
    if (tag == 76) {
        uint32_t deletes;
        if (words < tail + 3 || display_word(vmo, cap, at + tail + 2, &deletes) ||
            deletes != words - tail - 3)
            return -1;
    }
    h.valid = 1;
    *out = h;
    return 0;
}
// HDI persists layer attributes across DoCmdRequest batches. Decode
// geometry from the same stable cursor snapshot as the buffer handle.
static void display_attribute(zx_handle_t vmo,size_t cap,size_t at,unsigned words,
                              unsigned tag,struct display_batch *b) {
    uint32_t screen,id,v[5]={0};
    if (words<6 || display_word(vmo,cap,at+3,&screen) || screen ||
        display_word(vmo,cap,at+4,&id)) return;
    unsigned n=words-5;
    if (tag==68 ? (n!=5 && n!=2) : tag==69 || tag==70 ? n!=4 :
        tag==71 || tag==72 || tag==73 || tag==78 ? n!=1 : 1) return;
    for (unsigned j=0;j<n;j++) if (display_word(vmo,cap,at+5+j,v+j)) return;
    unsigned i=0;
    while (i<b->plane_count && b->planes[i].id!=id) ++i;
    if (i==4) return;
    if (i==b->plane_count) ++b->plane_count;
    struct fl_plane *p=b->planes+i;
    p->id=id;
    p->fields |= 1u<<(tag-68);
    switch(tag) {
    case 68: p->opacity=(v[0]&255) ? v[n-1]&255 : 255; break;
    case 69: memcpy(&p->dest,v,16); break;
    case 70: memcpy(&p->crop,v,16); break;
    case 71: p->z=v[0]; break;
    case 72: p->premul=v[0]&255; break;
    case 73: p->transform=v[0]; break;
    case 78: p->blend=v[0]; break;
    }
}
static int display_batch(zx_handle_t vmo, size_t size, unsigned reply, struct display_batch *b) {
    uint64_t cursors[2], end[2];
    if (size < 32 || (size & 3) || size > (16u << 20) ||
        zx_vmo_read(vmo, cursors, 0, sizeof cursors))
        return -1;
    size_t cap = (size - 24) / 4;
    if (cursors[0] >= cap || cursors[1] >= cap)
        return -2;
    size_t start = cursors[0], n = (cap + cursors[1] - start) % cap;
    uint32_t begin, finish;
    if (n < 2 || display_word(vmo, cap, start, &begin) || begin != 1024 + reply ||
        display_word(vmo, cap, start + n - 1, &finish) || finish != 1026 + reply)
        return -3;
    struct display_batch sample = {.words = n, .read_pos = start, .write_pos = cursors[1]};
    unsigned scanned = 0;
    for (size_t i = 1; i < n - 1;) {
        uint32_t magic, tag, bytes;
        if (++scanned > 128 || n - i < 3 ||
            display_word(vmo, cap, start+i, &magic) || magic != 0xb5b5b5b5 ||
            display_word(vmo, cap, start+i+1, &tag) ||
            display_word(vmo, cap, start+i+2, &bytes) ||
            bytes < 12 || bytes % 4 || bytes / 4 > n - i - 1)
            return -4;
        // Account for every section, including vendor extensions. An extra
        // unknown command must not match the single-layer scanout whitelist.
        if ((!reply && (tag < 64 || tag > 85)) || (reply && (tag < 512 || tag > 535)))
            ++sample.unknown;
        {
            if (!reply && tag>=68 && tag<=78)
                display_attribute(vmo,cap,start+i,bytes/4,tag,&sample);
            if (!reply && (tag == 76 || tag == 65) && !sample.inputs++)
                display_unpack(vmo, cap, start + i, bytes / 4, tag, &sample.input);
            if (!reply && tag == 77 && bytes == 24 && sample.choices < 4) {
                unsigned j = sample.choices++;
                if (display_word(vmo, cap, start+i+4, &sample.choice[j].layer) ||
                    display_word(vmo, cap, start+i+5, &sample.choice[j].type))
                    return -4;
            }
            // Service 1.5 at 0x2a194 initializes result to -1. At
            // 0x2a214 both flags clear skips Commit and runs Validate.
            // Never infer a hardware failure from the default reply alone.
            if (!reply && tag == 82) {
                ++sample.requests;
                sample.mode_valid = sample.requests == 1 && bytes == 24 &&
                    !display_word(vmo, cap, start+i+3, &sample.display) &&
                    !display_word(vmo, cap, start+i+4, &sample.attempt) &&
                    !display_word(vmo, cap, start+i+5, &sample.force) &&
                    sample.attempt <= 1 && sample.force <= 1;
            }
            if (reply && tag == 515) {
                // ReplyCommitAndGetReleaseFence serializes a fence reference,
                // then the signed result of the display commit operation.
                uint32_t fence, result;
                if (bytes < 20 || display_word(vmo, cap, start+i+3, &fence) ||
                    display_word(vmo, cap, start+i+4, &result))
                    return -4;
                sample.has_commit = 1;
                sample.commit = (int32_t)result;
                sample.fence = (int32_t)fence >= 0;
                sample.section_bytes = bytes;
                // ReplyNotSkipInfo (0x2c1d0) adds display, flush and
                // parallel layer/composition vectors, each count prefixed.
                if (result && bytes >= 36) {
                    uint32_t types;
                    if (!display_word(vmo, cap, start+i+5, &sample.display) &&
                        !display_word(vmo, cap, start+i+6, &sample.flush) &&
                        !display_word(vmo, cap, start+i+7, &sample.changed) &&
                        sample.flush <= 1 && sample.changed <= (bytes/4 - 9)/2 &&
                        !display_word(vmo, cap, start+i+8+sample.changed, &types) &&
                        types == sample.changed && types * 2 + 9 == bytes/4) {
                        sample.validated = 1;
                        sample.choices = types < 4 ? types : 4;
                        for (unsigned j = 0; j < sample.choices; ++j)
                            if (display_word(vmo, cap, start+i+8+j, &sample.choice[j].layer) ||
                                display_word(vmo, cap, start+i+9+types+j, &sample.choice[j].type))
                                return -4;
                    }
                }
            }
            if (tag >= 64 && tag <= 85)
                sample.mask |= 1u << (tag - 64);

            if (!sample.count++)
                sample.first = tag;
            sample.last = tag;
        }
        i += bytes / 4;
    }
    if (zx_vmo_read(vmo, end, 0, sizeof end) || memcmp(cursors, end, sizeof end))
        return -5;
    *b = sample;
    return 0;
}
