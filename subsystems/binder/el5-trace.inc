// SPDX-License-Identifier: GPL-2.0-only
// Only decode a known reply header on the exact service pair. No requests,
// string contents, key descriptors, paths, or Binder route IDs are logged.
// The caller holds the guest gate, including while recording an ioctl.
enum el5_stage {
    EL5_NONE, EL5_DAEMON, EL5_MANAGER, EL5_APP, EL5_GROUP, EL5_POLICY, EL5_INSTALL,
};
static enum el5_stage el5_stage(const char *client, const char *server, unsigned code) {
    if ((code == 0x21 || code == 0x22) && !strncmp(client, "u:r:storage_manager:s0", 128) &&
        !strncmp(server, "u:r:storage_daemon:s0", 128))
        return EL5_DAEMON;
    if ((code == 0x31 || code == 0x32) && !strncmp(client, "u:r:el5_filekey_manager:s0", 128) &&
        !strncmp(server, "u:r:storage_manager:s0", 128))
        return EL5_MANAGER;
    if (code >= 3 && code <= 8 && !strncmp(client, "u:r:installs:s0", 128) &&
        !strncmp(server, "u:r:el5_filekey_manager:s0", 128)) {
        if (code == 3 || code == 4)
            return EL5_APP;
        if (code == 7 || code == 8)
            return EL5_GROUP;
        if (code == 5)
            return EL5_POLICY;
    }
    if ((code == 0x28 || code == 0x29) && !strncmp(client, "u:r:foundation:s0", 128) &&
        !strncmp(server, "u:r:installs:s0", 128))
        return EL5_INSTALL;
    return EL5_NONE;
}

struct el5_header {
    int32_t status;
    int32_t units;
    const char *layout;
};

static struct el5_header el5_decode(enum el5_stage stage, unsigned code, const char *body,
                                    size_t bytes, size_t offsets, unsigned flags) {
    struct el5_header out = {INT32_MIN, -1, "invalid"};
    if (!stage || !body || offsets || (flags & 8) || bytes < 4)
        return out;
    int32_t status;
    memcpy(&status, body, 4);
    // VOL_AL00 storage and filekey proxies read Int32 + String16.
    // InstalldHost::HandleSetEncryptionDir writes Int32 + String (8-bit).
    // Delete and SetFilePathPolicy replies carry just Int32.
    int string = code == 0x21 || code == 0x31 || code == 3 || code == 7 || code == 0x28;
    if (bytes == 4 && (!string || status))
        return (struct el5_header){status, -1, "status"};
    if (!string || bytes < 8)
        return out;
    int32_t units;
    memcpy(&units, body + 4, 4);
    size_t width = stage == EL5_INSTALL ? 1u : 2u;
    if (units < 0 || ((8 + ((size_t)units + 1) * width + 3) & ~(size_t)3) != bytes)
        return out;
    return (struct el5_header){status, units, width == 1 ? "str8" : "str16"};
}

// A sequence identifies just this server's synchronous worker invocation.
// A nested callback has a different depth and cannot overwrite its parent.
static _Thread_local struct el5_span {
    unsigned seq, code, policies;
    enum el5_stage stage;
    long result;
} el5_spans[ROUTE_DEPTH + 1];

static void el5_begin(unsigned level, const char *client, const char *server, unsigned code) {
    static unsigned serial;
    enum el5_stage stage = el5_stage(client, server, code);
    el5_spans[level] = (struct el5_span){0};
    if (stage)
        el5_spans[level] = (struct el5_span){.seq = ++serial, .code = code, .stage = stage};
}

int binder_el5_appkey(void) {
    return el5_spans[depth].stage == EL5_DAEMON;
}

void binder_el5_no_provider(void) {
    const struct el5_span *s = &el5_spans[depth];
    if (s->stage != EL5_INSTALL || s->code != 0x28 || !s->seq)
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    TRACE("FL_EL5_NO_PROVIDER pid=%u seq=%u\n", pid, s->seq);
}

static void el5_sample(unsigned level, unsigned pid, unsigned from, enum el5_stage stage, unsigned code,
                       const char *body, size_t bytes, size_t offsets, unsigned flags, int delivery) {
    if (!stage)
        return;
    static const char *const names[] = {"", "daemon", "manager", "app", "group", "policy", "install"};
    struct el5_header h = el5_decode(stage, code, body, bytes, offsets, flags);
    static unsigned counts[EL5_INSTALL + 1][2][2];
    unsigned n = ++counts[stage][code & 1][!!(h.status || delivery)];
    if (n <= 32 || !(n & (n - 1)))
        TRACE("FL_EL5_REPLY pid=%u from=%u seq=%u stage=%s code=%x bytes=%zu layout=%s status=%d units=%d delivery=%d\n",
              pid, from, el5_spans[level].seq, names[stage], code, bytes, h.layout, h.status, h.units, delivery);
}

// Report actual completion of the policy setter in the same worker that
// sends the reply, independently of the client's transport return value.
static void el5_finish(unsigned level, unsigned pid, const char *body, size_t size,
                       size_t offsets, unsigned flags, int sent) {
    const struct el5_span *span = &el5_spans[level];
    if (!span->seq || span->code != 0x28)
        return;
    struct el5_header h = el5_decode(EL5_INSTALL, span->code, body, size, offsets, flags);
    static unsigned counts[2];
    unsigned n = ++counts[!!(h.status || !sent || span->result)];
    if (n <= 32 || !(n & (n - 1)))
        TRACE("FL_EL5_END pid=%u seq=%u policies=%u last_rc=%ld layout=%s status=%d units=%d sent=%d\n",
              pid, span->seq, span->policies, span->result, h.layout, h.status, h.units, sent);
}

void binder_el5_ioctl(unsigned cmd, unsigned kind, long result, enum el5_scope scope) {
    const char *domain = guest_domain();
    if (strcmp(domain, "u:r:installs:s0") && strcmp(domain, "u:r:storage_daemon:s0") &&
        strcmp(domain, "u:r:el5_filekey_manager:s0"))
        return;
    struct el5_span *span = &el5_spans[depth];
    if (cmd == 0x400cf554u && span->seq) {
        ++span->policies;
        span->result = result;
    }
    // Rate-limit probes independently so a busy GET does not hide the SET.
    static unsigned counts[256][2];
    unsigned n = ++counts[cmd & 255][result != 0];
    if (n <= 16 || !(n & (n - 1))) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        const char *target = scope == FL_SCOPE_ROOT ? "root" : scope == FL_SCOPE_PRIVATE ? "el5" :
                             scope == FL_SCOPE_DATA ? "data" : "other";
        TRACE("FL_EL5_IOCTL pid=%u seq=%u code=%x cmd=%x kind=%u rc=%ld samples=%u target=%s\n",
              pid, span->seq, span->code, cmd, kind, result, n, target);
    }
}

// OpenHarmony IStorageManager / IStorageDaemon IDLs use different codes.
// In particular 0x21 is InactiveUserKey or GenerateAppkey depending on
// the endpoint. Never infer authentication from a delivered request.
static void user_storage_trace(const char *client, const char *server, unsigned code,
                               int reply, const char *body, size_t bytes,
                               size_t offsets, unsigned flags, int delivery) {
    static const char *const operations[] = {"activate", "deactivate", "lock", "unlock", "query"};
    static const unsigned codes[2][5] = {{32, 33, 34, 35, 36}, {20, 21, 26, 27, 28}};
    unsigned layer;
    if (!strncmp(client, "u:r:accountmgr:s0", 128) && !strncmp(server, "u:r:storage_manager:s0", 128))
        layer = 0;
    else if (!strncmp(client, "u:r:storage_manager:s0", 128) && !strncmp(server, "u:r:storage_daemon:s0", 128))
        layer = 1;
    else
        return;
    unsigned i = 0;
    while (i < 5 && codes[layer][i] != code)
        ++i;
    if (i == 5)
        return;
    // Only exact int32 replies. No request data, token, secret or query
    // output reaches this trace. INT32_MIN denotes an unobserved status.
    int32_t status = INT32_MIN;
    if (reply && body && bytes == 4 && !offsets && !(flags & 8) && i != 4)
        memcpy(&status, body, 4);
    static unsigned counts[2][5][2][2];
    unsigned n = ++counts[layer][i][!!reply][!!(delivery || status)];
    if (n <= 8 || !(n & (n - 1)))
        TRACE("FL_USER_STORAGE via=%s op=%s event=%s delivery=%d status=%d samples=%u\n",
              layer ? "daemon" : "manager", operations[i], reply ? "reply" : "request", delivery, status, n);
}

#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
#include "el5-existing.inc"
#endif
