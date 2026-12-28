// SPDX-License-Identifier: GPL-2.0-only
// libsoftbus_server.z.so publishes SA 4700 even when InitSoftBusServer
// unwinds through LooperDeinit. Classify only known init dictionary entries.
// The offsets are relative to _hilog_ at 0x31c in this exact build.
static int softbus_server_build(const struct file *lib) {
    static const unsigned char note[] = {
        4,0,0,0, 16,0,0,0, 3,0,0,0, 'G','N','U',0,
        0x20,0x80,0x55,0xe6,0xb2,0xa1,0xee,0x7e,0x65,0x5d,0x4a,0x91,0x9a,0xb4,0x4a,0xa0,
    };
    return lib && lib->data && lib->size >= 0x2fc + sizeof note &&
           !memcmp(lib->data + 0x2fc, note, sizeof note);
}

// Report each decoding boundary once. Never print unrecognized packet fields.
static void softbus_boundary(unsigned pid, unsigned step) {
    static const char *const names[] = {"frame", "header", "dictionary", "module", "build", "offset",
                                        "inline", "comm_svc", "rendered"};
    static unsigned seen;
    if (seen & (1u << step))
        return;
    seen |= 1u << step;
    char line[88];
    snprintf(line, sizeof line, "FL_SOFTBUS_LOG pid=%u decoded=%s\n", pid, names[step]);
    zx_debug_write(line, strlen(line));
}

// libhilog_inner.so 0x13ea0 writes a typed byte count followed by exactly
// strlen bytes. Do not scan for string markers elsewhere in the frame.
static size_t softbus_string(const unsigned char *p, size_t n, unsigned *len) {
    size_t prefix = hilog_field(p, n, 0x40, len);
    return prefix && *len && *len <= n - prefix ? prefix : 0;
}

// The alternate encoder at 0x14944 sends "%{public}s" and a single
// preformatted string. Match only the known function and literal body.
// A trailing public error number is syntax checked and never retained.
static int softbus_rendered(const unsigned char *p, size_t n, const unsigned char *fmt, size_t len) {
    static const char *const funcs[] = {"InitSoftBusServer", "InitServicesAndModules"};
    static const char prefix[] = "%{public}s# ", suffix[] = "%{public}d";
    if (len < sizeof prefix - 1 || memcmp(fmt, prefix, sizeof prefix - 1))
        return 0;
    fmt += sizeof prefix - 3;
    len -= sizeof prefix - 3;
    int has_code = len >= sizeof suffix - 1 &&
                   !memcmp(fmt + len - (sizeof suffix - 1), suffix, sizeof suffix - 1);
    if (has_code)
        len -= sizeof suffix - 1;
    for (size_t i = 0; i < sizeof funcs / sizeof *funcs; ++i) {
        size_t fn = strlen(funcs[i]);
        if (n < fn + len || memcmp(p, funcs[i], fn) || memcmp(p + fn, fmt, len))
            continue;
        size_t pos = fn + len;
        if (!has_code)
            return pos == n;
        if (pos < n && p[pos] == '-')
            ++pos;
        if (pos == n || n - pos > 10)
            return 0;
        for (; pos < n; ++pos)
            if (p[pos] < '0' || p[pos] > '9')
                return 0;
        return 1;
    }
    return 0;
}

static void softbus_hilog_frame(const unsigned char *frame, size_t n, unsigned pid) {
    size_t start = hilog_payload_offset(frame, n);
    unsigned module, offset;
    softbus_boundary(pid, 0);
    if (!start)
        return;
    softbus_boundary(pid, 1);
    const unsigned char *p = frame + start;
    size_t left = n - start;
    unsigned len = 0;
    int rendered = 0;
    const struct file *lib = NULL;
    size_t a = bms_uint(p, left, &module);
    if (a) {
        if (!bms_uint(p + a, left - a, &offset))
            return;
        softbus_boundary(pid, 2);
        if (module != 0xe6558020u)
            return;
        softbus_boundary(pid, 3);
    } else {
        a = softbus_string(p, left, &len);
        if (!a)
            return;
        softbus_boundary(pid, 6);
        // COMM_LABELS[1] in libsoftbus_dfx.z.so. The upper domain
        // byte is replaced by flags at libhilog_inner.so 0x14cac.
        if ((frame[3] >> 2) != sizeof "CommSvc" || memcmp(frame + 32, "CommSvc", sizeof "CommSvc") ||
            frame[28] != 1 || frame[29] != 0x57 || frame[30] != 0)
            return;
        softbus_boundary(pid, 7);
        p += a;
        left -= a;
        if (len == 10 && !memcmp(p, "%{public}s", 10)) {
            p += len;
            left -= len;
            a = softbus_string(p, left, &len);
            if (!a || a + len != left)
                return;
            p += a;
            rendered = 1;
            softbus_boundary(pid, 8);
        }
        lib = lookup("/system/lib64/libsoftbus_server.z.so");
        if (!softbus_server_build(lib))
            return;
        module = 0xe6558020u;
        offset = 0;
    }
    static const struct { unsigned offset; const char *stage; } stages[] = {
        {0x69b6d, "framework_failed"}, {0x7de81, "framework_ready"},
        {0x69b38, "bt_failed"}, {0x836ff, "sle_failed"},
        {0x8324e, "conn_failed"}, {0x835ab, "auth_failed"},
        {0x8327b, "disc_failed"}, {0x8321c, "buscenter_failed"},
        {0x831ee, "trans_failed"}, {0x833ad, "conn_event_failed"},
        {0x833e1, "disc_event_failed"}, {0x83115, "wifi_direct_failed"},
        {0x83142, "ble_direct_failed"}, {0x8316e, "paging_failed"},
        {0x832a8, "looper_failed"}, {0x8357e, "account_auth_failed"},
        {0x83196, "ddos_failed"}, {0x8399e, "stub_failed"},
        {0x832f3, "timer_failed"}, {0x832d0, "mcu_timer_failed"},
        {0x830c6, "dfx_failed"},
    };
    static unsigned char seen[sizeof stages / sizeof *stages];
    for (size_t i = 0; i < sizeof stages / sizeof *stages; ++i) {
        if (lib) {
            size_t pos = 0x31c + stages[i].offset;
            if (pos >= lib->size)
                continue;
            const unsigned char *fmt = lib->data + pos;
            size_t room = lib->size - pos;
            const unsigned char *end = memchr(fmt, 0, room < 128 ? room : 128);
            if (!end)
                continue;
            size_t bytes = end - fmt;
            if (rendered ? !softbus_rendered(p, len, fmt, bytes)
                         : (len != bytes || memcmp(p, fmt, bytes)))
                continue;
            offset = stages[i].offset;
        }
        if (offset != stages[i].offset)
            continue;
        softbus_boundary(pid, 5);
        if (seen[i] || (!lib && !softbus_server_build(lookup("/system/lib64/libsoftbus_server.z.so"))))
            return;
        softbus_boundary(pid, 4);
        seen[i] = 1;
        char msg[112];
        snprintf(msg, sizeof msg, "FL_SOFTBUS_INIT pid=%u module=%x offset=%x stage=%s%s\n",
                 pid, module, offset, stages[i].stage,
                 !lib ? "" : rendered ? " source=rendered" : " source=inline");
        zx_debug_write(msg, strlen(msg));
        return;
    }
}

// Return true for every frame from this domain to suppress raw history,
// including failed decoding and unexpected executables.
static int softbus_hilog_route(const char *domain, const char *exe,
                               const unsigned char *frame, size_t n, unsigned pid) {
    if (strcmp(domain, "u:r:softbus_server:s0"))
        return 0;
    if (!strcmp(exe, "/system/bin/sa_main"))
        softbus_hilog_frame(frame, n, pid);
    return 1;
}
