// SPDX-License-Identifier: GPL-2.0-only
#include "encoder.h"
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <x264.h>
#include <kvazaar.h>

struct fl_encoder {
    unsigned width, height;
    int64_t pts;
    x264_t *avc;
    const kvz_api *api;
    kvz_config *cfg;
    kvz_encoder *hevc;
    uint8_t *output;
    size_t capacity;
};

// Kvazaar 2.3.1 uses process-global strategy tables. Its API permits one
// live encoder. Never let a second component overwrite the first one's state.
static atomic_flag hevc_busy = ATOMIC_FLAG_INIT;

void fl_encoder_close(struct fl_encoder *e)
{
    if (!e) return;
    if (e->avc) x264_encoder_close(e->avc);
    if (e->api) {
        if (e->hevc) e->api->encoder_close(e->hevc);
        if (e->cfg) e->api->config_destroy(e->cfg);
        atomic_flag_clear(&hevc_busy);
    }
    free(e->output);
    free(e);
}

static int open_avc(struct fl_encoder *e, unsigned fps, unsigned rate, unsigned interval, unsigned cbr)
{
    x264_param_t p;
    if (x264_param_default_preset(&p, "ultrafast", "zerolatency")) return -EINVAL;
    p.i_width = e->width;
    p.i_height = e->height;
    p.i_csp = X264_CSP_I420;
    p.i_fps_num = p.i_timebase_den = fps;
    p.i_fps_den = p.i_timebase_num = 1;
    p.i_keyint_max = interval;
    p.b_repeat_headers = 1;
    p.b_annexb = 1;
    p.i_threads = 1;
    p.i_log_level = X264_LOG_ERROR;
    p.rc.i_rc_method = X264_RC_ABR;
    p.rc.i_bitrate = (rate + 500) / 1000;
    if (cbr) {
        p.rc.i_vbv_buffer_size = p.rc.i_bitrate; // one second in kbits
        p.rc.i_vbv_max_bitrate = p.rc.i_bitrate;
        p.rc.b_filler = 1;
        p.i_nal_hrd = X264_NAL_HRD_CBR;
    }
    e->avc = x264_encoder_open(&p);
    x264_param_cleanup(&p);
    return e->avc ? 0 : -EIO;
}

static int open_hevc(struct fl_encoder *e, unsigned fps, unsigned rate, unsigned interval)
{
    const kvz_api *api = kvz_api_get(8);
    if (!api) return -ENOTSUP;
    if (atomic_flag_test_and_set(&hevc_busy)) return -EBUSY;
    e->api = api;
    kvz_config *p = e->cfg = api->config_alloc();
    if (!p || !api->config_init(p)) return -ENOMEM;
    p->enable_logging_output = 0;
    if (!api->config_parse(p, "preset", "ultrafast") ||
        !api->config_parse(p, "gop", "0")) return -EINVAL;
    p->width = e->width;
    p->height = e->height;
    p->framerate = p->framerate_num = fps;
    p->framerate_denom = 1;
    p->intra_period = interval;
    p->vps_period = 1;
    p->target_bitrate = rate;
    p->rc_algorithm = KVZ_LAMBDA;
    p->open_gop = 0;
    p->threads = 0;
    p->owf = 0;
    p->wpp = 0;
    e->hevc = api->encoder_open(p);
    return e->hevc ? 0 : -EIO;
}

int fl_encoder_open(struct fl_encoder **out, unsigned codec, unsigned w,
                    unsigned h, unsigned fps, unsigned rate, unsigned interval)
{
    return fl_encoder_open_mode(out, codec, w, h, fps, rate, interval, 0);
}

int fl_encoder_open_mode(struct fl_encoder **out, unsigned codec, unsigned w, unsigned h,
                         unsigned fps, unsigned rate, unsigned interval, unsigned cbr)
{
    if (!out) return -EINVAL;
    *out = NULL;
    if ((codec != FL_ENCODER_AVC && codec != FL_ENCODER_HEVC) ||
        w < 64 || h < 64 || w > 4096 || h > 4096 || ((w | h) & 1) ||
        !fps || fps > 240 || rate < 1000 || rate > 500000000 ||
        !interval || interval > 65535 || cbr > 1) return -EINVAL;
    if (cbr && codec != FL_ENCODER_AVC) return -ENOTSUP;
    struct fl_encoder *e = calloc(1, sizeof *e);
    if (!e) return -ENOMEM;
    e->width = w;
    e->height = h;
    int rc = codec == FL_ENCODER_AVC ? open_avc(e, fps, rate, interval, cbr)
                                     : open_hevc(e, fps, rate, interval);
    if (rc) {
        fl_encoder_close(e);
        return rc;
    }
    *out = e;
    return 0;
}

static int frame_avc(struct fl_encoder *e, const uint8_t *src[3], int ys, int cs,
                     int force, const uint8_t **data, size_t *size)
{
    x264_picture_t in, out;
    x264_picture_init(&in);
    in.i_pts = e->pts++;
    in.i_type = force ? X264_TYPE_IDR : X264_TYPE_AUTO;
    in.img.i_csp = X264_CSP_I420;
    in.img.i_plane = 3;
    for (int i = 0; i < 3; ++i) {
        in.img.plane[i] = (uint8_t *)src[i];
        in.img.i_stride[i] = i ? cs : ys;
    }
    x264_nal_t *nals;
    int count;
    int len = x264_encoder_encode(e->avc, &nals, &count, &in, &out);
    if (len <= 0 || count < 1) return -EIO;
    // x264 guarantees all NAL units in an access unit are contiguous.
    *data = nals[0].p_payload;
    *size = (size_t)len;
    return 0;
}

static int flatten(struct fl_encoder *e, kvz_data_chunk *chunks, uint32_t len)
{
    if (!len) return -EIO;
    if (len > e->capacity) {
        uint8_t *tmp = realloc(e->output, len);
        if (!tmp) return -ENOMEM;
        e->output = tmp;
        e->capacity = len;
    }
    size_t off = 0;
    for (; chunks; chunks = chunks->next) {
        if (chunks->len > len - off) return -EIO;
        memcpy(e->output + off, chunks->data, chunks->len);
        off += chunks->len;
    }
    return off == len ? 0 : -EIO;
}

static int frame_hevc(struct fl_encoder *e, const uint8_t *src[3], int ys, int cs,
                      int force, const uint8_t **data, size_t *size)
{
    const kvz_api *api = e->api;
    if (!e->hevc) return -EIO;
    // Kvazaar has no per-picture force-IDR flag. With no delayed pictures a
    // fresh closed GOP can be started without dropping any access units.
    if (force && e->pts) {
        api->encoder_close(e->hevc);
        e->hevc = api->encoder_open(e->cfg);
        if (!e->hevc) return -EIO;
    }
    unsigned pw = (e->width + 7) & ~7u, ph = (e->height + 7) & ~7u;
    kvz_picture *pic = api->picture_alloc(pw, ph);
    if (!pic) return -ENOMEM;
    pic->pts = e->pts++;
    // Extend edges to full coding units. The SPS signals the visible crop.
    for (int i = 0; i < 3; ++i) {
        int shift = !!i;
        unsigned w = e->width >> shift, h = e->height >> shift;
        unsigned pitch = pic->stride >> shift;
        for (unsigned row = 0; row < (ph >> shift); ++row) {
            const uint8_t *line = src[i] + (size_t)(row < h ? row : h - 1) * (i ? cs : ys);
            uint8_t *dst = pic->data[i] + (size_t)row * pitch;
            memcpy(dst, line, w);
            memset(dst + w, line[w-1], pitch - w);
        }
    }
    kvz_data_chunk *chunks = NULL;
    uint32_t len = 0;
    int ok = api->encoder_encode(e->hevc, pic, &chunks, &len, NULL, NULL, NULL);
    api->picture_free(pic);
    int rc = ok ? flatten(e, chunks, len) : -EIO;
    if (chunks) api->chunk_free(chunks);
    if (rc) return rc;
    *data = e->output;
    *size = len;
    return 0;
}

int fl_encoder_frame(struct fl_encoder *e, const uint8_t *y, const uint8_t *u,
                     const uint8_t *v, int ys, int cs, int force, const uint8_t **data, size_t *size)
{
    if (!data || !size) return -EINVAL;
    *data = NULL;
    *size = 0;
    if (!e || !y || !u || !v || ys < (int)e->width || cs < (int)e->width / 2)
        return -EINVAL;
    const uint8_t *src[] = {y, u, v};
    return e->avc ? frame_avc(e, src, ys, cs, force, data, size)
                  : frame_hevc(e, src, ys, cs, force, data, size);
}
