// SPDX-License-Identifier: MIT
// Each band owns disjoint ranges of the retired predictor and output.
#include <dispatch/dispatch.h>
struct fl_bands {
   unsigned length, moved[6];
   bool motion;
   uint32_t headers[6];
   uint8_t *old, *packet;
   const uint8_t *pixels;
};

static void fl_encode_band(void *arg, size_t i)
{
   struct fl_bands *b = arg;
   unsigned len = b->length, off = i * len;
   uint8_t *ref = b->old + off;
   const uint8_t *src = b->pixels + off;
   char *out = (char *)b->packet + off;
   if (!memcmp(ref, src, len))
      return;
   if (b->motion && len == FL_MOVE_SIZE)
      b->moved[i] = fl_move_predict(ref, src, (uint8_t *)out);
   int prefix = b->moved[i] ? (int)FL_MOVE_PREFIX : 0;
   unsigned packed = fl_pack_blocks(ref, src, len);
   int n = packed ? LZ4_compress_default((char *)ref, out+prefix, packed, len-1-prefix) : 0;
   if (prefix && !packed && !memcmp(ref,src,len)) {
      b->headers[i] = 0x80000000u | FL_MOVE_TAG | prefix;
      return;
   }
   if (n) n += prefix;
   // Use the spent predictor as scratch. Retain the temporal encoding
   // when trying a literal would save little even in the best case.
   if (!n || (unsigned)n > len/5) {
      int literal = LZ4_compress_default((const char *)src, (char *)ref, len,
                                         n ? n-1 : (int)len-1);
      if (literal) {
         memcpy(out, ref, literal);
         b->headers[i] = literal;
         return;
      }
   }
   if (!n) {
      memcpy(out, src, len);
      b->headers[i] = len;
   } else {
      b->headers[i] = 0x80000000u | (prefix ? FL_MOVE_TAG : 0) | n;
   }
}

static bool fl_dense_frame(const uint8_t *a, const uint8_t *b, unsigned size)
{
   // Sampling only selects the encoder. Both paths inspect every pixel.
   unsigned diff = 0;
   for (unsigned off = 0; off + 64 <= size; off += 8192)
      if (memcmp(a + off, b + off, 64) && ++diff >= size / 65536)
         return true;
   return false;
}

static int fl_send_bands(struct vtest_context *ctx, const uint8_t *src, unsigned size)
{
   struct fl_bands b = { .motion = ctx->readback.motion, .length = size / 6, .old = ctx->previous,
                         .packet = ctx->readback.packet, .pixels = src };
   dispatch_apply_f(6, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0),
                    &b, fl_encode_band);
   unsigned total = sizeof b.headers;
   for (unsigned i = 0; i < 6; ++i)
      total += b.headers[i] & (FL_MOVE_TAG-1);
   ctx->readback.send = readback_us();
   if (total >= size) {
      uint32_t raw = ctx->readback.tag & 0x60000000u;
      if (vtest_block_write(ctx->out_fd, &raw, 4) != 4) return -EIO;
      return vtest_block_write(ctx->out_fd, (void *)src, size);
   }
   uint32_t header[7] = { 0x80000000u | FL_BAND_TAG | ctx->readback.tag | total };
   memcpy(header + 1, b.headers, sizeof b.headers);
   if (ctx->readback.count < 2048)
      fprintf(stderr,"FL_IO_BANDS n=%u wire=%u moved=%u\n", ctx->readback.count+1,total+4,
              b.moved[0]+b.moved[1]+b.moved[2]+b.moved[3]+b.moved[4]+b.moved[5]);
   if (vtest_block_write(ctx->out_fd, header, sizeof header) != sizeof header) return -EIO;
   for (unsigned i = 0; i < 6; ++i) {
      int n = b.headers[i] & (FL_MOVE_TAG-1);
      if (n && vtest_block_write(ctx->out_fd, b.packet + i*b.length, n) != n)
         return -EIO;
   }
   return total + 4;
}
