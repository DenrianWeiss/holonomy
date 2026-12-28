// HiLog dictionary integers start with five payload bits and a continuation
// bit. String lengths have the same layout with tag 0x40.
static size_t hilog_field(const unsigned char *p, size_t n, unsigned tag, unsigned *out) {
    if (!n || (p[0] & 0xc0) != tag)
        return 0;
    unsigned value = p[0] & 31;
    size_t i = 1;
    if (p[0] & 32) {
        for (unsigned shift = 5; ; shift += 7) {
            if (i == n || shift > 26 || (shift == 26 && p[i] > 63))
                return 0;
            unsigned b = p[i++];
            value |= (b & 127) << shift;
            if (!(b & 128)) {
                if (!b)
                    return 0;
                break;
            }
        }
    }
    *out = value;
    return i;
}

static size_t bms_uint(const unsigned char *p, size_t n, unsigned *out) {
    return hilog_field(p, n, 0, out);
}

static int bms_marker(const unsigned char *data, size_t n, const char *key) {
    size_t len = strlen(key);
    for (size_t i = 0; i + len <= n; ++i)
        if (data[i] == (unsigned char)*key && !memcmp(data + i, key, len))
            return 1;
    return 0;
}

// The guest emits only dictionary references, fixed package markers and
// recognized status candidates. Resolve formats offline against the same ELF.
static void bms_payload(const unsigned char *data, size_t n, unsigned service) {
    if (n > 2048)
        n = 2048;
    unsigned module, offset;
    size_t a = bms_uint(data, n, &module);
    if (!a || module < 65535)
        return;
    size_t b = bms_uint(data + a, n - a, &offset);
    if (!b || offset >= 0x100000)
        return;
    // Check the immutable image build ID before associating the format.
    if (module != bms_module_id(service))
        return;
    n -= a + b;
    data += a + b;
    unsigned scene = bms_marker(data, n, "SceneBoard") ||
                     bms_marker(data, n, "com.ohos.sceneboard");
    unsigned provider = bms_marker(data, n, "animatronix") || bms_marker(data, n, "Animatronix");
    unsigned code = 0;
    for (size_t i = 0; i + 4 <= n; ++i) {
        unsigned word;
        if ((data[i] & 0xe0) != 0x20 || !bms_uint(data + i, n - i, &word))
            continue;
        if (known_bms_error(word))
            code = word;
        else if (!(word & 1) && known_bms_error(word >> 1))
            code = word >> 1;
        if (code)
            break;
    }
    // Bound distinct formats separately from the desktop and error samples.
    static struct entry { unsigned module, offset, code, scene, provider, count; } table[1024];
    unsigned base = code || scene || provider ? 768 : 0;
    unsigned limit = base ? 256 : 768;
    for (unsigned i = 0; i < limit; ++i) {
        struct entry *e = table + base + ((offset + i) % limit);
        if (!e->count)
            *e = (struct entry){module, offset, code, scene, provider, 0};
        if (e->module != module || e->offset != offset || e->scene != scene ||
            e->code != code || e->provider != provider)
            continue;
        unsigned count = ++e->count;
        if (count == 1 || count == 128 || ((scene || provider) && count <= 8)) {
            char msg[144];
            snprintf(msg, sizeof msg, "FL_BMS_DICT module=%x offset=%x scene=%u candidate=%u samples=%u provider=%u\n",
                     module, offset, scene, code, count, provider);
            zx_debug_write(msg, strlen(msg));
        }
        if (!service) {
            // Offsets into libbms.z.so's _hilog_ section (base 0x31c) for the
            // lifecycle and SceneBoard-enable milestones in bms_key_event_mgr,
            // bundle_user_mgr_host_impl and bundle_data_mgr.
            static const struct { const char *name; unsigned offset; } stages[] = {
                {"proc_main_start", 0xc517},
                {"proc_main_not_ready", 0x60f3},
                {"proc_main_end", 0x65861},
                {"proc_main_setparam_fail", 0x70d08},
                {"proc_install_fail", 0x4b7c0},
                {"bms_start_begin", 0xd003},
                {"bms_db_ok", 0x26983},
                {"bms_preload_fail", 0x6f4de},
                {"bms_first_boot", 0xdef6},
                {"bms_reinstall", 0x2712d},
                {"bms_infos_missing", 0x3c299},
                {"bms_start_end", 0x663a1},
                {"after_bms_start", 0xc218},
                {"create_user_start", 0xdd63},
                {"create_user_end", 0x84994},
                {"create_user_bundles", 0x4ac9c},
                {"handle_scb_user", 0x62959},
                {"setapp_can_not_find", 0x1d07c},
                {"setapp_uid_invalid", 0x153e5},
                {"setapp_failed", 0x533e4},
            };
            for (unsigned j = 0; j < sizeof stages / sizeof *stages; ++j) {
                if (stages[j].offset != offset)
                    continue;
                if (count == 1 || count == 64) {
                    char msg[112];
                    snprintf(msg, sizeof msg, "FL_BMS_STAGE stage=%s offset=%x candidate=%u samples=%u\n",
                             stages[j].name, offset, code, count);
                    zx_debug_write(msg, strlen(msg));
                }
                break;
            }
        }
        return;
    }
}

// Legacy tag+payload helper kept for focused host tests. Live datagrams use
// bms_hilog_frame alone so each frame increments the format table once.
static void bms_dictionary(const unsigned char *data, size_t n, unsigned service) __attribute__((unused));
static void bms_dictionary(const unsigned char *data, size_t n, unsigned service) {
    const unsigned char *end = memchr(data, 0, n < 65 ? n : 65);
    if (end)
        bms_payload(end + 1, n - (end + 1 - data), service);
}

// libhilog_inner.so 0x22b68..0x22b8c writes a 32-byte HiLog header,
// the NUL-terminated tag and the payload. The socket sees the concatenation,
// irrespective of which iovec contains a tag, length, or dictionary field.
// Accept only complete frames, never search past unknown headers for a marker.
static size_t hilog_payload_offset(const unsigned char *frame, size_t n) {
    if (n <= 28 || n > 65535 || (size_t)(frame[0] | (frame[1] << 8)) != n)
        return 0;
    size_t tag = frame[3] >> 2, header;
    if (!tag)
        return 0;
    if (n >= 32 + tag && !frame[31 + tag] && !memchr(frame + 32, 0, tag - 1)) {
        header = 32;
        if ((frame[31] & 0x20) && n < 32 + tag + 16)
            return 0;
    } else if (n >= 28 + tag && !frame[27 + tag] && !memchr(frame + 28, 0, tag - 1)) {
        header = 28;
    } else {
        return 0;
    }
    size_t offset = header + tag + (header == 32 && (frame[31] & 0x20) ? 16 : 0);
    return offset < n ? offset : 0;
}

static void bms_hilog_frame(const unsigned char *frame, size_t n, unsigned service) {
    size_t offset = hilog_payload_offset(frame, n);
    if (offset)
        bms_payload(frame + offset, n - offset, service);
}
