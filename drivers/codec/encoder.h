// SPDX-License-Identifier: GPL-2.0-only
#ifndef FL_CODEC_ENCODER_H
#define FL_CODEC_ENCODER_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { FL_ENCODER_AVC = 1, FL_ENCODER_HEVC = 2 };
struct fl_encoder;

// Synchronous, one I420 picture in, one Annex B access unit out. Units are
// frames per second, bits per second and frames per key interval. All
// functions return 0 or negative errno. Serialize access to each instance.
int fl_encoder_open(struct fl_encoder **out, unsigned codec, unsigned width,
                    unsigned height, unsigned fps, unsigned bitrate, unsigned key_interval);
// cbr=0 uses average-rate control. cbr=1 selects AVC VBV/HRD with filler.
// HEVC does not provide hard CBR and returns -ENOTSUP if requested.
int fl_encoder_open_mode(struct fl_encoder **out, unsigned codec, unsigned width,
                         unsigned height, unsigned fps, unsigned bitrate,
                         unsigned key_interval, unsigned cbr);
// Each IDR carries its own parameter sets. Data is valid until the next
// frame or close. Input planes only need to remain valid during this call.
int fl_encoder_frame(struct fl_encoder *, const unsigned char *y, const unsigned char *u,
                     const unsigned char *v, int y_stride, int uv_stride, int force_idr,
                     const unsigned char **data, size_t *size);
void fl_encoder_close(struct fl_encoder *);

#ifdef __cplusplus
}
#endif
#endif
