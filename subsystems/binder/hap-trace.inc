// IAccessTokenManager.idl (17d88bfb). Diagnostic only. No guest-supplied
// string, token or parcel value is included in the output.
static const char *hap_reply_class(unsigned code, const char *data, size_t size,
                                   unsigned flags, size_t objects) {
    if (flags & 8)
        return "transport";
    if (size < 4 || objects)
        return "layout";
    uint32_t status;
    memcpy(&status, data, 4);
    // Fixed public AccessTokenError categories. Do not print unknown words.
    if (status == 201)
        return "denied";
    if (status == 12100004)
        return "missing";
    if (status)
        return "error";
    if (code != 18 && code != 10)
        return "ok";
    if ((code == 18 && size != 12) || (code == 10 && size < 12))
        return "layout";
    uint32_t low;
    memcpy(&low, data + 4, 4);
    return !low ? "empty" : ((low >> 27) & 3u) ? "nonhap" : "hap";
}
// Consumed on the same guest thread at ioctl return. It is a static
// category only and cannot affect the Binder result or task credentials.
static _Thread_local const char *lookup_kind;
const char *binder_take_hap_lookup(void) {
    const char *kind = lookup_kind;
    lookup_kind = NULL;
    return kind;
}

static void hap_reply_sample(unsigned code, unsigned scene, const char *data, size_t size,
                             unsigned flags, size_t objects, int delivered) {
    static unsigned calls[128][2];
    if (code >= 128)
        return;
    unsigned n = ++calls[code][!!scene];
    if (n > (code == 18 ? 160u : 8u) && (n & (n - 1)))
        return;
    const char *kind = hap_reply_class(code, data, size, flags, objects);
    if (code == 18 && !delivered && n <= 64)
        lookup_kind = kind;
    TRACE("FL_TOKEN_REPLY code=%u scene=%u bytes=%zu class=%s delivery=%d samples=%u\n",
          code, !!scene, size, kind, delivered, n);
}

// Classify only the two boot user ranges. Require the exact UTF-16
// interface descriptor and a bounded, aligned parcel before reading the
// first IDL argument. InitHapToken wraps HapInfoParcel in a presence word.
static const char *hap_user_range(unsigned code, const char *body, size_t size) {
    static const char iface[] = "OHOS.Security.AccessToken.IAccessTokenManager";
    size_t end = 12 + sizeof iface * 2;
    size_t off = (end + 3) & ~(size_t)3;
    if ((code != 18 && code != 10) || size < off + 4)
        return "unknown";
    uint32_t value;
    memcpy(&value, body + 8, 4);
    if (value != sizeof iface - 1)
        return "unknown";
    for (size_t i = 0; i < sizeof iface; ++i)
        if (body[12 + 2 * i] != iface[i] || body[13 + 2 * i])
            return "unknown";
    memcpy(&value, body + off, 4);
    if (code == 10) {
        if (value != 1 || size < off + 8)
            return "unknown";
        memcpy(&value, body + off + 4, 4);
    }
    return value == 100 ? "main" : !value ? "system" : "other";
}

static void hap_call_sample(unsigned code, uint32_t self, const char *data, size_t size,
                            int scene) {
    static unsigned counts[2][2];
    if (code != 18 && code != 10)
        return;
    unsigned n = ++counts[code == 18][!!scene];
    if (n > 160 && (n & (n - 1)))
        return;
    const char *caller = !self ? "empty" : ((self >> 27) & 3u) == 1 ? "native" : "other";
    TRACE("FL_TOKEN_CALL code=%u scene=%u caller=%s user=%s samples=%u\n",
          code, !!scene, caller, hap_user_range(code, data, size), n);
}
