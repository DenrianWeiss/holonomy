// SPDX-License-Identifier: GPL-2.0-only
// The service returns ALREADY_EXISTS without the String16 out parameter.
// The SDK only unmarshals that parameter on a successful lookup. Preserve
// the original failure unless the native filesystem independently confirms
// the exact current group binding. Never record raw keys or log identifiers.
#include "../fuchsia-extension/el5-path.h"
enum { EL5_GROUP_SLOTS = 64, EL5_GROUP_LIMIT = 1024, EL5_ALREADY = 29300015 };
struct el5_group {
    unsigned seq, pid, bytes, traced;
    uint64_t target;
    char request[EL5_GROUP_LIMIT], path[512];
    unsigned char id[8];
    char wire[44];
    struct hub_dir dir;
};
// Like the spans, all accesses run under the process guest gate. Slots
// can be evicted while waiting. Sequence mismatch always fails closed.
static struct el5_group groups_el5[EL5_GROUP_SLOTS];
// VOL_AL00 libipc_single.z.so 0x81938..0x81a34 appends a per-call
// HiTraceId and WriteUint8(16) (a four-byte Parcel scalar), setting flag
// 0x80. It is not part of the SDK request. Determine the exact argument
// boundary independently before removing anything from the comparison.
// Keep the original transaction intact for delivery and compare every
// byte of the service input, including the UID and full String16 group.
static size_t el5_group_arguments(const char *body, size_t size, unsigned flags) {
    static const char token[] = "OHOS.Security.AccessToken.El5FilekeyManagerInterface";
    const size_t args = (12 + 2 * sizeof token + 3) & ~(size_t)3;
    const uint32_t header[3] = {256, 0, sizeof token - 1};
    if (!body || size < args + 20 || size > EL5_GROUP_LIMIT || size % 4 ||
        memcmp(body, header, sizeof header))
        return 0;
    for (size_t i = 0; i < sizeof token; ++i)
        if (body[12 + 2*i] != token[i] || body[13 + 2*i])
            return 0;
    // GenerateGroupIDKey: Uint32 uid, String16 group, String16 in/out.
    // Only an empty in/out string needs recovery.
    uint32_t units;
    memcpy(&units, body + args + 4, sizeof units);
    if (!units || units > 255)
        return 0;
    size_t end = args + 8 + 2 * (units + 1);
    size_t bytes = ((end + 3) & ~(size_t)3) + 8;
    if (size != bytes + ((flags & 0x80) ? 20 : 0))
        return 0;
    for (size_t i = args + 8; i < end - 2; i += 2)
        if (!body[i] && !body[i + 1])
            return 0;
    for (size_t i = end - 2; i < bytes; ++i)
        if (body[i])
            return 0;
    if (flags & 0x80) {
        uint32_t len;
        memcpy(&len, body + size - 4, sizeof len);
        if (len != 16)
            return 0;
    }
    return bytes;
}

static void el5_request(unsigned level, unsigned code, uint64_t target, const char *body,
                        size_t size, size_t offsets, unsigned flags) {
    struct el5_span *s = &el5_spans[level];
    if (!s->seq || s->stage != EL5_INSTALL || s->code != 0x28 || code != 7)
        return;
    struct el5_group *g = &groups_el5[s->seq % EL5_GROUP_SLOTS];
    memset(g, 0, sizeof *g);
    if (!(target >> 16) || offsets || (flags & 9))
        return;
    size_t args = el5_group_arguments(body, size, flags);
    TRACE("FL_EL5_GROUP seq=%u parsed=%u trace=%u\n", s->seq, !!args, !!(flags & 0x80));
    if (!args)
        return;
    g->traced = args != size;
    g->seq = s->seq;
    g->target = target;
    g->bytes = (unsigned)args;
    memcpy(g->request, body, args);
}

// Bind a service result only after a real, authorized group SET_POLICY.
void binder_el5_bound(const char *path, const unsigned char id[8], const struct hub_dir *dir) {
    unsigned seq = el5_spans[depth].seq;
    struct el5_group *g = &groups_el5[seq % EL5_GROUP_SLOTS];
    if (!seq || g->seq != seq || !g->pid || memcmp(g->id, id, 8) ||
        fl_el5_target(path) != 3 || strlen(path) >= sizeof g->path)
        return;
    strcpy(g->path, path);
    g->dir = *dir;
}

static size_t el5_existing(unsigned level, unsigned pid, unsigned owner, const char *domain,
                           unsigned code, char *body, size_t size, size_t offsets, unsigned flags,
                           uint64_t ticket) {
    const struct el5_span *s = &el5_spans[level];
    struct el5_group *g = &groups_el5[s->seq % EL5_GROUP_SLOTS];
    if (!s->seq || s->seq != g->seq || s->stage != EL5_INSTALL || s->code != 0x28 ||
        !pid || g->target >> 16 != owner || code != 7 || offsets || (flags & 9) || ticket ||
        el5_stage(guest_domain(), domain, code) != EL5_GROUP)
        return size;
    struct el5_header h = el5_decode(EL5_GROUP, code, body, size, offsets, flags);
    if (!h.status && h.units == 16 && size == sizeof g->wire && !body[40] && !body[41]) {
        unsigned char id[8] = {0};
        for (unsigned j = 0; j < 16; ++j) {
            unsigned c = (unsigned char)body[8 + j*2];
            if (body[9 + j*2])
                return size;
            if (c >= '0' && c <= '9')
                c -= '0';
            else if ((c | 32) >= 'a' && (c | 32) <= 'f')
                c = (c | 32) - 'a' + 10;
            else
                return size;
            id[j/2] = (unsigned char)(id[j/2] * 16 + c);
        }
        g->pid = pid;
        memcpy(g->id, id, sizeof id);
        memcpy(g->wire, body, 40);
        return size;
    }
    if (h.status != EL5_ALREADY || size != 4)
        return size;
    int rc = -ENOENT;
    unsigned matches = 0, bound = 0, service = 0, traced = 0;
    for (unsigned i = 0; i < EL5_GROUP_SLOTS; ++i) {
        const struct el5_group *old = &groups_el5[i];
        if (!old->path[0])
            continue;
        ++bound;
        if (old->target != g->target || old->pid != pid)
            continue;
        ++service;
        if (old->bytes != g->bytes || memcmp(old->request, g->request, g->bytes))
            continue;
        ++matches;
        traced = (old->traced << 1) | g->traced;
        rc = hub_el5_verify(old->path, old->id, &old->dir);
        if (rc)
            break;
        // Successful read-only lookup. The installer still performs its
        // normal SET_POLICY and rechecks the live inode on that operation.
        memcpy(body, old->wire, sizeof old->wire);
        size = sizeof old->wire;
        break;
    }
    TRACE("FL_EL5_EXISTING seq=%u original=%d match=%u verify=%d bound=%u service=%u trace_pair=%u\n",
          s->seq, h.status, matches, rc, bound, service, traced);
    return size;
}
