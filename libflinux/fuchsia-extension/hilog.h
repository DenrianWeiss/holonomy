// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FL_SERVICE(name) "u:r:" #name ":s0",
static const char *const hilog_services[] = {
#include "hilog-services.inc"
};
#undef FL_SERVICE
enum { HILOG_SERVICES = sizeof hilog_services / sizeof *hilog_services };

struct hilog_config {
    char magic[4];
    uint8_t level, service, match_domain, reserved;
    uint32_t domain;
};
_Static_assert(sizeof(struct hilog_config) == 12, "bootfs HiLog v1");

static inline int hilog_config_valid(const struct hilog_config *c) {
    return !memcmp(c->magic, "HLG1", 4) && !c->reserved && c->match_domain <= 1 &&
           (c->match_domain || !c->domain) && c->service <= HILOG_SERVICES &&
           (!c->level || (c->level >= 3 && c->level <= 7));
}

struct hilog_event {
    uint32_t pid, tid, domain;
    uint8_t service, type, level, header;
};

// OH HiLogMsg and the commercial extension share the initial bitfields.
// Neither guest-supplied credentials nor tags, trace IDs or arguments are
// copied. The compact commercial payload need not be a terminated string.
static inline int hilog_frame(const struct hilog_config *c,
                               const uint8_t *p, size_t n, struct hilog_event *event) {
    if (!c->level || n < 29 || n != (unsigned)(p[0] | (p[1] << 8)))
        return 0;
    unsigned fields = p[2] | (p[3] << 8);
    unsigned level = (fields >> 7) & 7, tag = fields >> 10;
    if (level < c->level || !tag)
        return 0;
    unsigned header = 28;
    if (n >= 32 + tag && !p[31 + tag] && !memchr(p + 32, 0, tag - 1)) {
        header = 32;
        if ((p[31] & 0x20) && n < 32 + tag + 16)
            return 0;
    } else if (n < 28 + tag || p[27 + tag] || memchr(p + 28, 0, tag - 1) || p[n - 1])
        return 0;
    // Commercial wire format adds a word before PID/TID. The final
    // header byte is flags; hilogd restores the system domain prefix for
    // non-APP types. OH uses the full last word as the domain.
    unsigned type = (fields >> 3) & 15;
    uint32_t domain;
    memcpy(&domain, p + header - 4, 4);
    if (header == 32)
        domain = (domain & 0xffffffu) | (type ? 0x0d000000u : 0);
    if (c->match_domain && c->domain != domain)
        return 0;
    *event = (struct hilog_event){.level = level, .domain = domain, .type = type, .header = header};
    return 1;
}

static inline int hilog_decode(const struct hilog_config *c, const char *context,
                               const uint8_t *p, size_t n, struct hilog_event *event) {
    if (!hilog_frame(c, p, n, event))
        return 0;
    unsigned i = c->service ? c->service - 1 : 0;
    while (i < HILOG_SERVICES && strcmp(context, hilog_services[i])) {
        if (c->service)
            return 0;
        ++i;
    }
    if (i >= HILOG_SERVICES)
        return 0;
    event->service = i;
    return 1;
}

struct hilog_budget {
    uint64_t until;
    uint32_t used, dropped;
};

// Extract up to two longest printable runs from raw HiLog payload bytes
// (works for both plain and compact/dict-encoded argument strings).
static inline int hilog_printable_summary(const uint8_t *p, size_t n, char *out, size_t cap) {
    if (!cap || n < 6)
        return 0;
    size_t best1 = 0, len1 = 0, best2 = 0, len2 = 0;
    size_t i = 0;
    while (i < n) {
        if (p[i] >= 32 && p[i] <= 126) {
            size_t start = i;
            while (i < n && p[i] >= 32 && p[i] <= 126)
                ++i;
            size_t len = i - start;
            if (len >= 6) {
                if (len > len1) {
                    best2 = best1; len2 = len1;
                    best1 = start; len1 = len;
                } else if (len > len2) {
                    best2 = start; len2 = len;
                }
            }
        } else {
            ++i;
        }
    }
    if (!len1)
        return 0;
    size_t pos = 0;
    const size_t order[2][2] = {{best2, len2}, {best1, len1}};
    for (unsigned k = 0; k < 2; ++k) {
        size_t s = order[k][0], l = order[k][1];
        if (!l || (k == 0 && (!len2 || best1 == best2)))
            continue;
        if (l > 140)
            l = 140;
        if (pos && pos + 2 < cap) {
            out[pos++] = ' ';
            out[pos++] = '|';
        }
        for (size_t j = 0; j < l && pos + 1 < cap; ++j)
            out[pos++] = (char)p[s + j];
    }
    out[pos] = 0;
    return (int)pos;
}

// Per supervisor, across all sender threads. Reserve capacity for FATAL.
static inline int hilog_admit(struct hilog_budget budget[2], unsigned level,
                              uint64_t now, unsigned *dropped) {
    struct hilog_budget *b = budget + (level == 7);
    if (now >= b->until) {
        b->used = 0;
        b->until = now + 1000000000ULL;
    }
    if (b->used >= (level == 7 ? 2u : 4u)) {
        if (b->dropped != UINT32_MAX)
            ++b->dropped;
        return 0;
    }
    ++b->used;
    *dropped = b->dropped;
    b->dropped = 0;
    return 1;
}

static inline int hilog_format(char *buf, size_t capacity, const struct hilog_event *e,
                               unsigned dropped, int history) {
    int len = snprintf(buf, capacity,
                       "%s service=%s level=%c pid=%u tid=%u domain=0x%08x type=%u hdr=%u dropped=%u\n",
                       history ? "FL_LOG_HISTORY" : "FL_HILOG", hilog_services[e->service],
                       "???DIWEF"[e->level], e->pid, e->tid, e->domain, e->type, e->header, dropped);
    return len > 0 && (size_t)len < capacity ? len : 0;
}
