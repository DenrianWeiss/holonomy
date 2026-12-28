#include <stdint.h>
// The ExtensionManager callback is a local export in the originating
// client (ConnectAbilityCommon, 0xa37c). Consider only a unique exported
// node in a translated parcel. Never expose pointers or foreign handles.
static inline unsigned desktop_connection_node(const char *body, size_t cap,
        size_t size, size_t offsets, unsigned owner) {
    if (!body || !owner || owner > 65535 || size > cap || size > SIZE_MAX - 7 ||
        !offsets || (offsets & 7) || offsets > cap)
        return 0;
    size_t end = (size + 7) & ~(size_t)7;
    if (end > cap - offsets)
        return 0;
    unsigned node = 0;
    uint64_t next = 0;
    for (size_t i = 0; i < offsets; i += 8) {
        uint64_t off, id;
        uint32_t type;
        memcpy(&off, body + end + i, 8);
        if (off < next || off > size || size - off < 24 || (off & 3))
            return 0;
        next = off + 24;
        memcpy(&type, body + off, 4);
        memcpy(&id, body + off + 8, 8);
        if (type != 0x73682a85 || (id >> 16) != owner)
            continue;
        if (node || !(id & 65535))
            return 0;
        node = id & 65535;
    }
    return node;
}

// Only record known desktop package markers and transaction metadata. Never
// copy a path, token or a raw parcel into the guest console.
static int package_marker(const char *body, size_t size, const char *first, const char *second) {
    const char *words[] = {first, second};
    for (unsigned j = 0; j < 2; ++j) {
        const char *word = words[j];
        size_t len = strlen(word);
        for (size_t i = 0; i + len <= size; ++i) {
            if (body[i] != word[0])
                continue;
            if (!memcmp(body + i, word, len))
                return 1;
            if (i + 2 * len > size)
                continue;
            size_t k = 0;
            while (k < len && body[i + k * 2] == word[k] && !body[i + k * 2 + 1])
                ++k;
            if (k == len)
                return 1;
        }
    }
    return 0;
}

static int scene_marker(const char *body, size_t size) {
    return package_marker(body, size, "com.ohos.sceneboard", "SceneBoard");
}

static void install_sample(unsigned code, int reply, int scene, size_t size, int value, int rc) {
    static struct sample {
        unsigned code, count;
        int reply, scene, value, rc;
        size_t size;
    } counters[256];
    for (unsigned i = 0; i < sizeof counters / sizeof *counters; ++i) {
        struct sample *s = &counters[i];
        if (!s->count)
            *s = (struct sample){code, 0, reply, scene, value, rc, size};
        if (s->code != code || s->reply != reply || s->scene != scene ||
            s->value != value || s->rc != rc || (reply && s->size != size))
            continue;
        unsigned n = ++s->count;
        if (!(n & (n - 1))) {
            if (reply)
                TRACE("FL_INSTALL_REPLY code=%x bytes=%zu int32=%d delivery=%d scene=%d samples=%u\n",
                      code, size, value, rc, scene, n);
            else
                TRACE("FL_INSTALL_CALL code=%x scene=%d samples=%u\n", code, scene, n);
        }
        break;
    }
}

// Match the complete MessageParcel UTF-16 interface token, including its
// terminator. Transaction codes alone overlap with unrelated interfaces.
static inline int desktop_interface(const char *body, size_t size, const char *token, size_t count) {
    if (!body || size < 12 + 2 * count)
        return 0;
    unsigned units;
    memcpy(&units, body + 8, sizeof units);
    if (units != count - 1)
        return 0;
    for (size_t i = 0; i < count; ++i)
        if (body[12 + 2 * i] != token[i] || body[13 + 2 * i])
            return 0;
    return 1;
}

static inline int desktop_ams_request(unsigned code, const char *body, size_t size, unsigned flags) {
    static const char token[] = "ohos.aafwk.AbilityManager";
    static const char ext[] = "ohos.aafwk.ExtensionManager";
    // ConnectAbilityCommon uses the same code on two distinct services.
    if ((code == 1034 || code == 1003) && !(flags & 8) &&
        desktop_interface(body, size, ext, sizeof ext))
        return 2;
    // AttachAbilityThread (0xc1e30) and AbilityTransitionDone (0xc20e8)
    // delimit the client-side runtime launch and lifecycle execution.
    // Commercial StartUser uses TF_ASYNC. A one-way request has no BC_REPLY.
    return (code == 46 || code == 1034 || code == 1003 || (code >= 2 && code <= 5) || (code == 1048 && !(flags & 1))) && !(flags & 8) &&
           desktop_interface(body, size, token, sizeof token);
}

// OnUserCmdDone is shared by start and stop. Observe only its result, never
// the preceding user ID. Neither delivery nor a zero result implies SA ready.
static inline int desktop_user_done(unsigned code, const char *body, size_t size, size_t offsets,
                                    unsigned flags, int *result) {
    static const char token[] = "ohos.aafwk.UserCallback";
    const size_t args = (12 + 2 * sizeof token + 3) & ~(size_t)3;
    if (code || offsets || (flags & 8) || size != args + 8 ||
        !desktop_interface(body, size, token, sizeof token))
        return 0;
    memcpy(result, body + args + 4, 4);
    return 1;
}
