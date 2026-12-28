// SPDX-License-Identifier: GPL-2.0-only
// Read-only ZIP member reader for immutable ROM HAP/HSP archives.
// Supports stored (0) and raw DEFLATE (8) members and verifies the central
// directory CRC-32 and uncompressed size before any byte is published.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

struct fl_zip_member {
    uint16_t method;
    uint32_t crc;
    uint32_t csize;
    uint32_t usize;
    uint32_t data_off;
    size_t name_len;
    const unsigned char *name;
};

static inline uint16_t fl_zip_u16(const unsigned char *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t fl_zip_u32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint32_t fl_zip_crc_extend(uint32_t initial, const unsigned char *data, size_t size) {
    static const uint32_t tab[16] = {
        0x00000000u, 0x1db71064u, 0x3b6e20c8u, 0x26d930acu,
        0x76dc4190u, 0x6b6b51f4u, 0x4db26158u, 0x5005713cu,
        0xedb88320u, 0xf00f9344u, 0xd6d6a3e8u, 0xcb61b38cu,
        0x9b64c2b0u, 0x86d3d2d4u, 0xa00ae278u, 0xbdbdf21cu
    };
    uint32_t crc = initial ^ 0xffffffffu;
    // Amortize a byte-wise table over large ROM members. Keep it local so
    // simultaneous decompressions need no lazy-initialization lock.
    if (size >= 4096) {
        uint32_t byte[256];
        for (unsigned i = 0; i < 256; ++i) {
            uint32_t v = (i >> 4) ^ tab[i & 15u];
            byte[i] = (v >> 4) ^ tab[v & 15u];
        }
        for (size_t i = 0; i < size; ++i)
            crc = (crc >> 8) ^ byte[(crc ^ data[i]) & 255u];
        return crc ^ 0xffffffffu;
    }
    for (size_t i = 0; i < size; ++i) {
        uint32_t b = data[i];
        crc ^= b;
        crc = (crc >> 4) ^ tab[crc & 15u];
        crc = (crc >> 4) ^ tab[crc & 15u];
    }
    return crc ^ 0xffffffffu;
}

static inline uint32_t fl_zip_crc32(const unsigned char *data, size_t size) {
    return fl_zip_crc_extend(0, data, size);
}

struct fl_inf_bits {
    const unsigned char *p, *end;
    uint32_t buf;
    unsigned bits;
    int bad;
};

static inline uint32_t fl_inf_getbits(struct fl_inf_bits *b, unsigned n) {
    while (b->bits < n) {
        if (b->p >= b->end) {
            b->bad = 1;
            return 0;
        }
        b->buf |= (uint32_t)(*b->p++) << b->bits;
        b->bits += 8;
    }
    uint32_t out = n ? (b->buf & ((1u << n) - 1u)) : 0;
    b->buf >>= n;
    b->bits -= n;
    return out;
}

enum { FL_INF_PREFIX = 9 };
struct fl_inf_huff {
    uint16_t fast[1u << FL_INF_PREFIX];
    uint16_t count[16];
    uint16_t symbol[320];
};

static inline int fl_inf_huff_build(struct fl_inf_huff *h, const unsigned char *lens, unsigned n) {
    if (n > 320)
        return -1;
    memset(h->fast, 0, sizeof h->fast);
    memset(h->count, 0, sizeof h->count);
    for (unsigned i = 0; i < n; ++i)
        if (lens[i] < 16)
            h->count[lens[i]]++;
        else
            return -1;
    h->count[0] = 0;
    unsigned offs[16] = {0};
    unsigned next[16] = {0};
    for (unsigned len = 1; len < 16; ++len) {
        offs[len] = offs[len - 1] + h->count[len - 1];
        next[len] = (next[len - 1] + h->count[len - 1]) << 1;
        if (next[len] + h->count[len] > (1u << len))
            return -1;
    }
    for (unsigned sym = 0; sym < n; ++sym)
        if (lens[sym]) {
            unsigned len = lens[sym];
            h->symbol[offs[len]++] = (uint16_t)sym;
            if (len > FL_INF_PREFIX)
                continue;
            unsigned code = next[len]++, rev = 0;
            for (unsigned j = 0; j < len; ++j)
                rev = (rev << 1) | ((code >> j) & 1u);
            for (unsigned j = rev; j < (1u << FL_INF_PREFIX); j += 1u << len)
                h->fast[j] = (uint16_t)((sym << 4) | len);
        }
    return 0;
}

// Returns 0 on success or -1 on an incomplete/invalid Huffman code.
static inline int fl_inf_decode(struct fl_inf_bits *b, const struct fl_inf_huff *h) {
    // Peek without advancing p. Looking ahead across a stored-block
    // boundary must not consume the first byte of the next LEN field.
    if (b->end - b->p >= 2) {
        unsigned bits = b->buf | ((unsigned)fl_zip_u16(b->p) << b->bits);
        unsigned hit = h->fast[bits & ((1u << FL_INF_PREFIX) - 1)];
        if (hit) {
            fl_inf_getbits(b, hit & 15u);
            return (int)(hit >> 4);
        }
    }
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; ++len) {
        code |= (int)fl_inf_getbits(b, 1);
        if (b->bad)
            return -1;
        int count = h->count[len];
        if (code - count < first) {
            if ((unsigned)(index + (code - first)) < 320)
                return h->symbol[index + (code - first)];
            return -1;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

// A DEFLATE match may refer to the last 32 KiB of output. Retain that
// history plus space for one stored block before advancing the window.
enum { FL_ZIP_CHUNK = 256 * 1024, FL_ZIP_HISTORY = 32768,
       FL_ZIP_WINDOW = FL_ZIP_CHUNK + FL_ZIP_HISTORY + 65536 };
typedef int (*fl_zip_sink)(void *, const unsigned char *, size_t);
static inline int fl_inf_flush(unsigned char *out, size_t *pos, size_t *remaining,
                               fl_zip_sink sink, void *ctx) {
    if (sink(ctx, out, FL_ZIP_CHUNK))
        return -1;
    *pos -= FL_ZIP_CHUNK;
    *remaining -= FL_ZIP_CHUNK;
    memmove(out, out + FL_ZIP_CHUNK, *pos);
    return 0;
}

static inline int fl_inf_raw_sink(unsigned char *out, size_t usize,
                                  const unsigned char *in, size_t csize,
                                  fl_zip_sink sink, void *ctx) {
    static const uint16_t lbase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
        67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const unsigned char lext[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
        4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dbase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
        1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static const unsigned char dext[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
        9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    struct fl_inf_bits b = {in, in + csize, 0, 0, 0};
    size_t pos = 0;
    int last = 0;
    while (!last && !b.bad) {
        if (sink && pos >= FL_ZIP_CHUNK + FL_ZIP_HISTORY && fl_inf_flush(out, &pos, &usize, sink, ctx))
            return -1;
        last = (int)fl_inf_getbits(&b, 1);
        unsigned type = fl_inf_getbits(&b, 2);
        if (b.bad || type == 3)
            return -1;
        if (type == 0) {
            b.buf = 0;
            b.bits = 0;
            if ((size_t)(b.end - b.p) < 4)
                return -1;
            unsigned len = fl_zip_u16(b.p);
            unsigned nlen = fl_zip_u16(b.p + 2);
            b.p += 4;
            if (((len ^ 0xffffu) & 0xffffu) != nlen || (size_t)(b.end - b.p) < len || len > usize - pos)
                return -1;
            memcpy(out + pos, b.p, len);
            b.p += len;
            pos += len;
            continue;
        }
        struct fl_inf_huff lit, dist;
        unsigned char lengths[320];
        if (type == 1) {
            for (unsigned i = 0; i < 288; ++i)
                lengths[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
            if (fl_inf_huff_build(&lit, lengths, 288))
                return -1;
            for (unsigned i = 0; i < 32; ++i)
                lengths[i] = 5;
            if (fl_inf_huff_build(&dist, lengths, 32))
                return -1;
        } else {
            static const unsigned char order[19] = {
                16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
            };
            unsigned hlit = fl_inf_getbits(&b, 5) + 257;
            unsigned hdist = fl_inf_getbits(&b, 5) + 1;
            unsigned hclen = fl_inf_getbits(&b, 4) + 4;
            if (b.bad || hlit > 286 || hdist > 32)
                return -1;
            memset(lengths, 0, sizeof lengths);
            for (unsigned i = 0; i < hclen; ++i)
                lengths[order[i]] = (unsigned char)fl_inf_getbits(&b, 3);
            struct fl_inf_huff cl;
            if (fl_inf_huff_build(&cl, lengths, 19))
                return -1;
            unsigned total = hlit + hdist;
            unsigned n = 0;
            while (n < total) {
                int sym = fl_inf_decode(&b, &cl);
                if (sym < 0)
                    return -1;
                if (sym < 16) {
                    lengths[n++] = (unsigned char)sym;
                } else if (sym == 16) {
                    if (!n)
                        return -1;
                    unsigned rep = fl_inf_getbits(&b, 2) + 3;
                    if (n + rep > total)
                        return -1;
                    unsigned char prev = lengths[n - 1];
                    while (rep--)
                        lengths[n++] = prev;
                } else if (sym == 17) {
                    unsigned rep = fl_inf_getbits(&b, 3) + 3;
                    if (n + rep > total)
                        return -1;
                    while (rep--)
                        lengths[n++] = 0;
                } else {
                    unsigned rep = fl_inf_getbits(&b, 7) + 11;
                    if (n + rep > total)
                        return -1;
                    while (rep--)
                        lengths[n++] = 0;
                }
            }
            if (b.bad || !lengths[256] || fl_inf_huff_build(&lit, lengths, hlit) ||
                fl_inf_huff_build(&dist, lengths + hlit, hdist))
                return -1;
        }
        while (!b.bad) {
            if (sink && pos >= FL_ZIP_CHUNK + FL_ZIP_HISTORY && fl_inf_flush(out, &pos, &usize, sink, ctx))
                return -1;
            int sym = fl_inf_decode(&b, &lit);
            if (sym < 0)
                return -1;
            if (sym == 256)
                break;
            if (sym < 256) {
                if (pos >= usize)
                    return -1;
                out[pos++] = (unsigned char)sym;
                continue;
            }
            if (sym < 257 || sym > 285)
                return -1;
            unsigned lidx = (unsigned)(sym - 257);
            unsigned len = lbase[lidx] + fl_inf_getbits(&b, lext[lidx]);
            int dsym = fl_inf_decode(&b, &dist);
            if (dsym < 0 || dsym > 29)
                return -1;
            unsigned distv = dbase[dsym] + fl_inf_getbits(&b, dext[dsym]);
            if (b.bad || distv > pos || len > usize - pos)
                return -1;
            for (unsigned i = 0; i < len; ++i) {
                out[pos] = out[pos - distv];
                ++pos;
            }
        }
    }
    if (b.bad || b.p != b.end || pos != usize)
        return -1;
    return sink && pos ? sink(ctx, out, pos) : 0;
}

static inline int fl_inf_raw(unsigned char *out, size_t usize,
                             const unsigned char *in, size_t csize) {
    return fl_inf_raw_sink(out, usize, in, csize, NULL, NULL);
}

// Scan the central directory once. In enumeration mode the visitor sees
// validated entries only, with names borrowed from the immutable archive.
typedef int (*fl_zip_visit)(void *, const struct fl_zip_member *);
static inline int fl_zip_walk(const unsigned char *zip, size_t zsize,
                              const char *member, struct fl_zip_member *m,
                              fl_zip_visit visit, void *ctx) {
    if (!zip || zsize < 22 || (visit ? member != NULL : (!member || !m)))
        return -1;
    size_t mlen = member ? strlen(member) : 0;
    if (member && (!mlen || mlen > 255))
        return -1;
    size_t tail = zsize > 65557 ? 65557 : zsize;
    size_t eocd = SIZE_MAX;
    for (size_t off = zsize - 22; ; --off) {
        if (fl_zip_u32(zip + off) == 0x06054b50u &&
            off + 22 + fl_zip_u16(zip + off + 20) <= zsize) {
            eocd = off;
            break;
        }
        if (off == zsize - tail)
            break;
    }
    if (eocd == SIZE_MAX)
        return -1;
    unsigned count = fl_zip_u16(zip + eocd + 10);
    uint32_t cd_size = fl_zip_u32(zip + eocd + 12), cd_off = fl_zip_u32(zip + eocd + 16);
    if ((uint64_t)cd_off + cd_size > eocd || fl_zip_u32(zip + eocd + 4) ||
        fl_zip_u16(zip + eocd + 8) != count)
        return -1;
    size_t at = cd_off;
    for (unsigned i = 0; i < count; ++i) {
        if (at + 46 > zsize || at + 46 > (size_t)cd_off + cd_size)
            return -1;
        if (fl_zip_u32(zip + at) != 0x02014b50u)
            return -1;
        size_t nl = fl_zip_u16(zip + at + 28), el = fl_zip_u16(zip + at + 30),
               cl = fl_zip_u16(zip + at + 32);
        if (at + 46 + nl + el + cl > (size_t)cd_off + cd_size)
            return -1;
        if (visit || (nl == mlen && !memcmp(zip + at + 46, member, nl))) {
            struct fl_zip_member out = {
                .method = fl_zip_u16(zip + at + 10),
                .crc = fl_zip_u32(zip + at + 16),
                .csize = fl_zip_u32(zip + at + 20),
                .usize = fl_zip_u32(zip + at + 24),
                .name_len = nl,
                .name = zip + at + 46,
            };
            uint32_t lho = fl_zip_u32(zip + at + 42);
            if (out.method != 0 && out.method != 8)
                return -1;
            if ((uint64_t)lho + 30 > cd_off || fl_zip_u32(zip + lho) != 0x04034b50u ||
                (fl_zip_u16(zip + at + 8) & 1) || fl_zip_u16(zip + lho + 6) != fl_zip_u16(zip + at + 8) ||
                fl_zip_u16(zip + lho + 8) != out.method)
                return -1;
            size_t lnl = fl_zip_u16(zip + lho + 26), lel = fl_zip_u16(zip + lho + 28);
            if (lnl != nl || (uint64_t)lho + 30 + lnl + lel > UINT32_MAX ||
                (uint64_t)lho + 30 + lnl + lel + out.csize > cd_off ||
                memcmp(zip + lho + 30, out.name, nl))
                return -1;
            out.data_off = (uint32_t)(lho + 30 + lnl + lel);
            if (!visit) {
                *m = out;
                return 0;
            }
            if (visit(ctx, &out))
                return -1;
        }
        at += 46 + nl + el + cl;
    }
    return visit && at == (size_t)cd_off + cd_size ? 0 : -1;
}

static inline int fl_zip_find(const unsigned char *zip, size_t zsize,
                              const char *member, struct fl_zip_member *m) {
    return fl_zip_walk(zip, zsize, member, m, NULL, NULL);
}

// Extracts and verifies one member. Caller supplies out of capacity >= m.usize.
static inline int fl_zip_extract(const unsigned char *zip, size_t zsize,
                                 const struct fl_zip_member *m, unsigned char *out) {
    if (!zip || !m || !out || m->csize > zsize || m->data_off > zsize - m->csize)
        return -1;
    if (m->method == 0) {
        if (m->csize != m->usize)
            return -1;
        memcpy(out, zip + m->data_off, m->usize);
    } else if (m->method == 8) {
        if (fl_inf_raw(out, m->usize, zip + m->data_off, m->csize))
            return -1;
    } else {
        return -1;
    }
    return fl_zip_crc32(out, m->usize) == m->crc ? 0 : -1;
}
