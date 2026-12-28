// SPDX-License-Identifier: GPL-2.0-only
// IStandardMediaService and IStandardPlayerService both use code 1.
// Never interpret a parcel as a player status based on its size alone.
enum player_wire { PLAYER_UNKNOWN, PLAYER_MEDIA, PLAYER_REPLY, PLAYER_SERVICE, PLAYER_LISTENER,
                   CODEC_MANAGER, CODEC_LIST, CODEC_SERVICE, CODEC_LISTENER, CODEC_MANAGER_LISTENER, VIDEO_PRODUCER };
static enum player_wire player_wire_type(const char *body, size_t size) {
#define PLAYER_TOKEN(token) desktop_interface(body, size, token, sizeof(token))
    if (PLAYER_TOKEN("IStandardPlayerService"))
        return PLAYER_SERVICE;
    if (PLAYER_TOKEN("IStandardMediaService"))
        return PLAYER_MEDIA;
    if (PLAYER_TOKEN("IStandardMediaReply"))
        return PLAYER_REPLY;
    if (PLAYER_TOKEN("IStandardPlayerListener"))
        return PLAYER_LISTENER;
    if (PLAYER_TOKEN("IStandardAVCodecServiceInterface"))
        return CODEC_MANAGER;
    if (PLAYER_TOKEN("IStandardCodecListService"))
        return CODEC_LIST;
    if (PLAYER_TOKEN("IStandardCodecService"))
        return CODEC_SERVICE;
    if (PLAYER_TOKEN("IStandardCodecListener"))
        return CODEC_LISTENER;
    if (PLAYER_TOKEN("IStandardAVCodecListenerInterface"))
        return CODEC_MANAGER_LISTENER;
    if (PLAYER_TOKEN("surf.IBufferProducer"))
        return VIDEO_PRODUCER;
    return PLAYER_UNKNOWN;
#undef PLAYER_TOKEN
}

// ARM64 commercial PlayerServiceProxy methods returning a single status.
// Exclude getters, remote exceptions, and transport-level failures.
static int player_wire_status(enum player_wire wire, unsigned code, unsigned flags,
                              const char *body, size_t size, size_t offsets,
                              int delivery, int32_t *status) {
    if (wire != PLAYER_SERVICE || delivery || (flags & 8u) || !body ||
        size != sizeof(*status) || offsets || !status)
        return 0;
    switch (code) {
    case 0: case 1: case 2: case 3: case 4: case 7: case 8: case 9:
    case 14: case 15: case 16: case 17: case 18: case 30: case 31:
    case 34: case 35: case 37:
        memcpy(status, body, sizeof(*status));
        return 1;
    default:
        return 0;
    }
}

// Commercial PlayerListenerProxy sends OnInfo(type, extra, ...) or
// OnError(error, message). Never read a string, metadata or remote object.
static int player_listener_event(unsigned code, const char *body, size_t size,
                                 size_t offsets, int32_t *value, int32_t *extra) {
    const size_t start = (12 + 2 * sizeof("IStandardPlayerListener") + 3) & ~(size_t)3;
    if ((code != 1 && code != 2) || offsets || size < start + 8 ||
        !value || !extra || player_wire_type(body, size) != PLAYER_LISTENER)
        return 0;
    memcpy(value, body + start, sizeof(*value));
    *extra = 0;
    if (code == 1)
        memcpy(extra, body + start + 4, sizeof(*extra));
    return 1;
}

// 32-bit MessageParcel alignment also applies to the generation counter.
// CodecListenerProxy::OnError writes no buffer, pointer, or string.
static int codec_wire_error(unsigned code, const char *body, size_t size, size_t offsets,
                            int32_t *type, int32_t *error) {
    if (code || offsets || size != 76 || !type || !error ||
        player_wire_type(body, size) != CODEC_LISTENER)
        return 0;
    memcpy(type, body + 68, sizeof(*type));
    memcpy(error, body + 72, sizeof(*error));
    return 1;
}
