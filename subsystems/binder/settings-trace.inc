// SPDX-License-Identifier: GPL-2.0-only
// SceneBoard SettingsData diagnostics. Never emit a URI, value, account,
// predicate or raw hash. IDs are process-local and shared by reads/writes.
struct settings_sample {
    unsigned key, n;
};

// Only label this documented system setting. Other keys remain anonymous.
static int settings_rotation_key(const char *key, size_t n) {
    static const char rotation[] = "settings.general.accelerometer_rotation_status";
    return n == sizeof rotation - 1 && !memcmp(key, rotation, n);
}

static unsigned settings_key_id(const char *uri, size_t len) {
    static _Atomic uint64_t slots[128];
    static const char prefix[] = "datashare:///com.ohos.settingsdata/entry/settingsdata/";
    if (len < sizeof prefix || memcmp(uri, prefix, sizeof prefix - 1))
        return 0;
    for (size_t i = sizeof prefix - 1; i + 5 < len; ++i) {
        if ((uri[i] != '?' && uri[i] != '&') || memcmp(uri + i + 1, "key=", 4))
            continue;
        size_t start = i + 5;
        uint64_t tag = 14695981039346656037ull;
        for (i = start; i < len && uri[i] != '&' && uri[i] != '#'; ++i)
            tag = (tag ^ (unsigned char)uri[i]) * 1099511628211ull;
        if (i == start || !tag)
            return 0;
        for (unsigned j = 0; j < sizeof slots / sizeof *slots; ++j) {
            uint64_t seen = atomic_load_explicit(&slots[j], memory_order_relaxed);
            if (!seen && atomic_compare_exchange_strong_explicit(&slots[j], &seen, tag,
                    memory_order_relaxed, memory_order_relaxed)) {
                if (settings_rotation_key(uri + start, i - start))
                    TRACE("FL_SCENE_LABEL key=%u system=rotation\n", j + 1);
                return j + 1;
            }
            if (seen == tag)
                return j + 1;
        }
        return 0;
    }
    return 0;
}

// Commercial libdatashare_consumer: +674c0 Query, +6cdd4 UpdateEx
// (IDataShareService takes two Parcel::WriteString URI fields).
static struct settings_sample settings_request(unsigned code, const char *body, size_t size) {
    static const char service[] = "OHOS.DataShare.IDataShareService";
    static const char direct[] = "OHOS.DataShare.IDataShare";
    static atomic_uint counts[129][2];
    unsigned strings;
    size_t pos;
    if ((code == 0 || code == 100 || code == 21 || code == 121) &&
        desktop_interface(body, size, service, sizeof service)) {
        strings = 2;
        pos = 12 + 2 * sizeof service;
    } else if ((code == 5 || code == 7 || code == 19) &&
               desktop_interface(body, size, direct, sizeof direct)) {
        strings = 1;
        pos = 12 + 2 * sizeof direct;
    } else {
        return (struct settings_sample){0};
    }
    unsigned key = 0;
    for (unsigned i = 0; i < strings && !key; ++i) {
        pos = (pos + 3) & ~(size_t)3;
        if (pos > size || size - pos < 4)
            break;
        uint32_t len;
        memcpy(&len, body + pos, 4);
        pos += 4;
        if (len > 4096 || len >= size - pos || body[pos + len] || memchr(body + pos, 0, len))
            break;
        key = settings_key_id(body + pos, len);
        pos += len + 1;
    }
    // key=0 covers unrecognized layouts and non-SettingsData callers.
    unsigned query = code == 0 || code == 100 || code == 7;
    unsigned n = atomic_fetch_add_explicit(&counts[key][query], 1, memory_order_relaxed) + 1;
    return (struct settings_sample){key, n <= 3 || !(n & (n - 1)) ? n : 0};
}

static int settings_status(unsigned code, const char *body, size_t capacity, size_t size, size_t offsets,
                           unsigned flags, int delivered, int32_t *status) {
    if (!body || size > capacity || delivered || (flags & 8))
        return 0;
    if (code == 0 && size == 4 && !offsets) {
        // A null result has no stub or marshalled rows. Only the service
        // status remains (ISharedResultSetStub::CreateStub, OnQuery).
        memcpy(status, body, sizeof *status);
        return 1;
    }
    if (code == 0 || code == 100) {
        // Shared result object followed by ReadInt32 (+67544). Do not
        // interpret an unknown result set or direct Query's trailing string.
        if (size != 28 || offsets != 8 || capacity < 40)
            return 0;
        uint64_t off;
        memcpy(&off, body + 32, 8); // validated, aligned packet offsets
        if (off)
            return 0;
        body += 24;
    } else if (offsets || !((code == 5 && size == 4) ||
                            ((code == 19 || code == 21 || code == 121) && size == 8))) {
        return 0;
    }
    memcpy(status, body, sizeof *status);
    return 1;
}
