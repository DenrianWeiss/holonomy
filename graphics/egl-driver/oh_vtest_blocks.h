// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#include <string.h>

// For negotiated scanout sizes each bit covers 64 tightly packed pixels.
// Packed stream = one 256-byte record per set bit (ascending), then mask.
// Store modulo-256 temporal differences, decorrelating the two outer
// colour components against green. Both RGBA and BGRA round-trip exactly.
#define FL_BAND_TAG 0x04000000u
#define FL_BLOCK_TAG 0x08000000u
#define FL_BLOCK_BYTES 256u
#define FL_MASK_BYTES(n) ((n) / (8u * FL_BLOCK_BYTES))

// Negotiated per-band extension. A positive displacement reads later
// pixels, so low-to-high memmoves preserve all not-yet-used source bytes.
#define FL_MOVE_TAG 0x40000000u
#define FL_MOVE_SIZE 1382400u
#define FL_MOVE_PREFIX (4u + FL_MASK_BYTES(FL_MOVE_SIZE))

static inline int
fl_move_apply(uint8_t *history, const uint8_t *base, const uint8_t *prefix)
{
   int32_t delta;
   memcpy(&delta, prefix, 4);
   if (!delta || delta < -16*7680-64 || delta > 16*7680+64 || delta % 4)
      return -1;
   const uint8_t *mask = prefix + 4;
   const int blocks = FL_MOVE_SIZE / FL_BLOCK_BYTES;
   for (int i = 0; i < blocks; ++i) {
      int src = i * (int)FL_BLOCK_BYTES + delta;
      if ((mask[i/8] & (1u << (i%8))) &&
          (src < 0 || src > (int)(FL_MOVE_SIZE - FL_BLOCK_BYTES)))
         return -1;
   }
   if (history != base)
      memcpy(history, base, FL_MOVE_SIZE);
   for (int j = 0; j < blocks; ++j) {
      int i = delta > 0 ? j : blocks - 1 - j;
      if (mask[i/8] & (1u << (i%8))) {
         uint8_t *p = history + i * FL_BLOCK_BYTES;
         memmove(p, p + delta, FL_BLOCK_BYTES);
      }
   }
   return 0;
}

#ifdef FL_BLOCK_ENCODER
// Only distinctive, changing samples vote. No sampled result is trusted
// for reconstruction: every selected 64-pixel span must match exactly.
static inline unsigned
fl_move_predict(uint8_t *ref, const uint8_t *src, uint8_t *prefix)
{
   unsigned votes[33*33] = {0}, best = 0, trials = 0;
   int32_t delta = 0;
   for (unsigned y = 16; y < 164 && trials < 96; y += 3) {
      for (unsigned x = 19 + (y*37)%79; x < 1890 && trials < 96; x += 79) {
         unsigned off = y*7680 + 4*x;
         if (!memcmp(src+off,ref+off,32) || !memcmp(src+off,src+off+4,28))
            continue;
         ++trials;
         for (int dy = -16; dy <= 16; ++dy)
            for (int dx = -16; dx <= 16; ++dx) {
               int d = dy*7680 + dx*4;
               if (!memcmp(src+off,ref+off+d,32)) {
                  unsigned n = ++votes[(dy+16)*33+dx+16];
                  if (n > best) { best = n; delta = d; }
               }
            }
         if (best >= 8) goto found;
      }
   }
found:
   if (best < 3) return 0;
   memcpy(prefix, &delta, 4);
   memset(prefix+4, 0, FL_MOVE_PREFIX-4);
   unsigned moved = 0;
   for (int i = 0; i < (int)(FL_MOVE_SIZE / FL_BLOCK_BYTES); ++i) {
      int off = i * FL_BLOCK_BYTES;
      if (off+delta < 0 || off+delta > (int)(FL_MOVE_SIZE-FL_BLOCK_BYTES)) continue;
      if (!memcmp(src+off,ref+off+delta,FL_BLOCK_BYTES) &&
          memcmp(src+off,ref+off,FL_BLOCK_BYTES)) {
         prefix[4+i/8] |= 1u << (i%8);
         ++moved;
      }
   }
   if (moved < 32 || fl_move_apply(ref,ref,prefix)) return 0;
   return moved;
}
#endif

#ifdef FL_BLOCK_ENCODER
// 'history' is the spent predictor. Its storage is about to rotate into
// the next readback, so compact in place without touching the new image.
static inline unsigned
fl_pack_blocks(uint8_t *restrict history, const uint8_t *restrict pixels,
               unsigned size)
{
   uint8_t mask[FL_MASK_BYTES(14745600u)] = {0};
   unsigned bytes = FL_MASK_BYTES(size), used = 0;
   if ((size != 8294400 && size != 14745600 && size != 1382400 && size != 2457600))
      return 0;
   for (unsigned off = 0; off < size; off += FL_BLOCK_BYTES) {
      if (!memcmp(history + off, pixels + off, FL_BLOCK_BYTES))
         continue;
      unsigned block = off / FL_BLOCK_BYTES;
      mask[block / 8] |= 1u << (block % 8);
      used += FL_BLOCK_BYTES;
   }
   // Dense frames keep the existing full XOR/literal selector.
   if (!used || used > size - bytes)
      return 0;
   uint8_t *out = history;
   for (unsigned i = 0; i < bytes; ++i) {
      for (unsigned bits = mask[i]; bits; bits &= bits-1) {
         unsigned off = (8 * i + __builtin_ctz(bits)) * FL_BLOCK_BYTES;
         const uint8_t *a = pixels + off, *b = history + off;
         uint8_t planes[FL_BLOCK_BYTES];
         for (unsigned j = 0; j < 64; ++j) {
            unsigned k = 4*j;
            uint8_t g = a[k+1] - b[k+1];
            planes[j] = a[k] - b[k] - g;
            planes[64+j] = g;
            planes[128+j] = a[k+2] - b[k+2] - g;
            planes[192+j] = a[k+3] - b[k+3];
         }
         memcpy(out, planes, sizeof planes);
         out += sizeof planes;
      }
   }
   memcpy(out, mask, bytes);
   return used + bytes;
}
#endif

// Validate the entire decoded extent before modifying any reference pixels.
// The compressed records have been expanded in dst. After patching history
// one sequential copy supplies every pixel of the requested vtest resource.
static inline int
fl_unpack_blocks(uint8_t *dst, unsigned length, uint8_t *history,
                 const uint8_t *base, unsigned size)
{
   unsigned bytes = FL_MASK_BYTES(size);
   if ((size != 8294400 && size != 14745600 && size != 1382400 && size != 2457600) || length > size ||
       length <= bytes || (length - bytes) % FL_BLOCK_BYTES)
      return -1;
   const uint8_t *mask = dst + length - bytes;
   unsigned blocks = 0;
   for (unsigned i = 0; i < bytes; ++i)
      blocks += __builtin_popcount(mask[i]);
   if (blocks * FL_BLOCK_BYTES != length - bytes)
      return -1;
   if (base != history)
      memcpy(history, base, size);
   const uint8_t *in = dst;
   for (unsigned i = 0; i < bytes; ++i) {
      for (unsigned bits = mask[i]; bits; bits &= bits-1) {
         uint8_t *restrict p = history + (8 * i + __builtin_ctz(bits)) * FL_BLOCK_BYTES;
         for (unsigned j = 0; j < 64; ++j) {
            uint8_t g = in[64+j];
            p[4*j] += in[j] + g;
            p[4*j+1] += g;
            p[4*j+2] += in[128+j] + g;
            p[4*j+3] += in[192+j];
         }
         in += FL_BLOCK_BYTES;
      }
   }
   memcpy(dst, history, size);
   return 0;
}
