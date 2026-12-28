// SPDX-License-Identifier: GPL-2.0-only
#include "encoder.h"
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void roundtrip(unsigned type, const char *path)
{
    enum { W = 178, H = 146, YS = 192, CS = 96 };
    unsigned char y[YS*H], u[CS*H/2], v[CS*H/2];
    struct fl_encoder *e;
    assert(fl_encoder_open(&e, type, W-1, H, 25, 250000, 10) == -EINVAL && !e);
    assert(fl_encoder_open(&e, type, W, H, 25, 250000, 10) == 0);
    if (type == FL_ENCODER_HEVC) {
        struct fl_encoder *extra;
        assert(fl_encoder_open(&extra, type, W, H, 25, 250000, 10) == -EBUSY && !extra);
    }
    FILE *stream = path ? fopen(path, "wb") : NULL;
    assert(!path || stream);
    const unsigned char *data;
    size_t len;
    assert(fl_encoder_frame(e, y, u, v, W-1, CS, 0, &data, &len) == -EINVAL && !len && !data);
    uint32_t hash = 2166136261u;
    size_t total = 0;
    for (int f = 0; f < 16; ++f) {
        memset(u, 64 + f, sizeof u);
        memset(v, 180 - f, sizeof v);
        for (int j = 0; j < H; ++j)
            for (int i = 0; i < YS; ++i)
                y[j*YS+i] = 32 + ((i+j+f*4) % 160);
        assert(!fl_encoder_frame(e, y, u, v, YS, CS, f == 4, &data, &len));
        assert(data && len > 5 && !data[0] && !data[1] && (data[2] == 1 || (!data[2] && data[3] == 1)));
        if (stream) assert(fwrite(data, 1, len, stream) == len);
        for (size_t i = 0; i < len; ++i)
            hash = (hash ^ data[i]) * 16777619u;
        total += len;
    }
    if (stream) assert(!fclose(stream));
    fl_encoder_close(e);
    printf("encoder=%u frames=16 bytes=%zu hash=%08x\n", type, total, hash);
}

static void constant_rate(const char *path)
{
    // A flat picture compresses to almost nothing, exercising HRD filler.
    unsigned char y[128*128], uv[64*64];
    memset(y, 80, sizeof y);
    memset(uv, 128, sizeof uv);
    struct fl_encoder *e;
    assert(fl_encoder_open_mode(&e, FL_ENCODER_HEVC, 128, 128, 25, 256000, 25, 1) == -ENOTSUP && !e);
    assert(fl_encoder_open_mode(&e, FL_ENCODER_AVC, 128, 128, 25, 256000, 25, 1) == 0);
    FILE *stream = path ? fopen(path, "wb") : NULL;
    assert(!path || stream);
    size_t bytes = 0;
    for (int i = 0; i < 100; ++i) {
        const unsigned char *data;
        size_t len;
        assert(!fl_encoder_frame(e, y, uv, uv, 128, 64, 0, &data, &len));
        if (stream) assert(fwrite(data, 1, len, stream) == len);
        if (i >= 25) bytes += len;
    }
    // Exclude initial VBV fill. Three steady seconds at 256 kbit/s.
    assert(bytes >= 95040 && bytes <= 96960);
    if (stream) assert(!fclose(stream));
    fl_encoder_close(e);
    printf("AVC CBR steady bytes=%zu\n", bytes);
}

int main(int argc, char **argv)
{
    assert(argc == 1 || argc == 3 || argc == 4);
    roundtrip(FL_ENCODER_AVC, argc >= 3 ? argv[1] : NULL);
    roundtrip(FL_ENCODER_HEVC, argc >= 3 ? argv[2] : NULL);
    constant_rate(argc == 4 ? argv[3] : NULL);
    fl_encoder_close(NULL);
    return 0;
}
