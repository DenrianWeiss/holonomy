// SPDX-License-Identifier: GPL-2.0-only
// Read-only ARM64 CodecServer::Start error capture. Saved registers are
// meaningful only at the verified StatusChanged return site. Never emit
// object addresses, buffer contents or strings supplied by the application.
static int codec_read_at(uintptr_t base, size_t at, void *dst, size_t len) {
    if (base < 4096 || base >= (1UL << 48) - 4096 || at + len > 4096)
        return -1;
    return __arch_copy_from_user(dst, (const void *)(base + at), len);
}
static int codec_count_at(uintptr_t obj, unsigned off, size_t stride) {
    uintptr_t span[2];
    if (codec_read_at(obj, off, span, sizeof span) ||
        span[1] < span[0] || (span[1]-span[0]) % stride || span[1]-span[0] > 256 * stride)
        return -1;
    return (span[1]-span[0]) / stride;
}
static void codec_watch_error(unsigned n, unsigned tid, uintptr_t sp, uintptr_t fp) {
    if (!n || n > 16)
        return;
    lock_guest();
    uintptr_t end = guest_private_stack_limit(sp);
    if (!end)
        end = sp + guest_stack_left(sp);
    if (end <= sp || end - sp > (8UL << 20))
        end = trace_limit(sp);
    unsigned stage = 0;
    uintptr_t fn = 0, offset = 0;
    int rc = 0, surface = -1, allocated = -1, count = -1, wrapped = -1, target = -1;
    const char *backend = "-";
    for (unsigned depth = 0; depth < 32 && !(fp & 15); ++depth) {
        uintptr_t lr, next, off, lo, hi;
        if (watch_word_at(fp, &next, sp, end) || watch_word_at(fp+8, &lr, sp, end) ||
            next <= fp || next > end)
            break;
        lr &= 0xffffffffffffUL;
        const char *name = trace_module(lr, &off, &lo, &hi);
        if (!name || !strstr(name, "libav_codec_service.z.so") || off != 0x531a4) {
            fp = next;
            continue;
        }
        // StatusChanged saved Start's x20 (this) and x21 (decoder rc).
        uintptr_t server, raw, table, obj;
        stage = 1;
        if (next - fp != 336 || watch_word_at(fp+32, &server, sp, end) ||
            watch_word_at(fp+24, &raw, sp, end))
            break;
        rc = (int32_t)raw;
        stage = 2;
        if (codec_read_at(server, 0, &table, 8) || table != lr-off+0xc9878 ||
            codec_read_at(server, 72, &obj, 8) || codec_read_at(obj, 0, &table, 8) ||
            codec_read_at(table, 40, &fn, 8))
            break;
        stage = 3;
        name = trace_module(fn, &offset, &lo, &hi);
        if (!name)
            break;
        const char *slash = strrchr(name, '/');
        backend = slash ? slash+1 : name;
        stage = 4;
        if (!strcmp(backend, "libhcodec.z.so") && offset == 0x421e4 &&
            table == fn-offset+0xce600) {
            // HDecoder::AllocateBuffersOnPort selects OMX (+2312), dynamic
            // (+2313) or Surface. Port buffer entries advance by 88 bytes.
            uintptr_t s;
            unsigned char flags[2];
            unsigned coding;
            struct { int width, height, align, format; uint64_t usage; } cfg;
            if (codec_read_at(obj, 2192, &s, 8) || codec_read_at(obj, 2316, &target, 4) ||
                codec_read_at(obj, 2312, flags, 2) || codec_read_at(obj, 1312, &coding, 4) ||
                codec_read_at(obj, 1632, &cfg, sizeof cfg))
                break;
            stage = 6;
            surface = !!s;
            count = codec_count_at(obj, 1744, 88);
            LOG("FL_CODEC_OMX n=%u coding=%x omx=%d dynamic=%d width=%d height=%d format=%d usage=%lx in=%d out=%d\n",
                n, coding, !!flags[0], !!flags[1], cfg.width, cfg.height, cfg.format,
                (unsigned long)cfg.usage, codec_count_at(obj, 1720, 88), count);
            break;
        }
        if (strcmp(backend, "libhevc_decoder.z.so") || offset != 0x1acc4 ||
            table+40 != fn-offset+0x42318 || obj < 608)
            break;
        obj -= 608; // HevcDecoder secondary vtable thunk
        uintptr_t s, primary;
        unsigned char flag;
        if (codec_read_at(obj, 0, &primary, 8) || primary != fn-offset+0x421a0 ||
            codec_read_at(obj, 24, &s, 8) || codec_read_at(obj, 320, &target, 4) ||
            codec_read_at(obj, 1192, &flag, 1))
            break;
        stage = 5;
        surface = !!s;
        allocated = !!flag;
        count = codec_count_at(obj, 232, 16);
        wrapped = codec_count_at(obj, 296, 16);
        break;
    }
    LOG("FL_CODEC_BACKEND pid=%d tid=%u n=%u stage=%u rc=%d lib=%.52s start=%lx surface=%d allocated=%d target=%d out=%d wrappers=%d\n",
        pid, tid, n, stage, rc, backend, (unsigned long)offset, surface, allocated, target, count, wrapped);
    unlock_guest();
}
