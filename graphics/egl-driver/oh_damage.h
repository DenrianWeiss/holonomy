#pragma once
#include <stdint.h>
#include <string.h>

// Top-left origin. No boxes denotes the conservative full-frame fallback.
struct oh_box { int x, y, w, h; };
struct oh_region { int count; struct oh_box boxes[32]; };
struct oh_damage_state {
   struct oh_region pending, staged;
   int valid, detect;
   struct oh_presentation {
      uint32_t seq;
      int stride, format;
      struct oh_region delta;
   } history[6];
};

static inline struct oh_region
oh_from_egl(int width, int height, const int *rects, int count)
{
   struct oh_region result = {0};
   if (!rects || count < 1 || count > 32)
      return result;
   for (int i = 0; i < count; ++i, rects += 4) {
      int x = rects[0], y = rects[1], w = rects[2], h = rects[3];
      if (x < 0 || y < 0 || w <= 0 || h <= 0 || w > width || h > height ||
          x > width - w || y > height - h)
         return (struct oh_region){0};
      result.boxes[result.count++] = (struct oh_box){x, height-y-h, w, h};
   }
   return result;
}

// Each NativeWindow buffer has a distinct age. EGL age describes the retained
// software raster only. Repair the selected slot back to its last presentation.
static inline struct oh_region
oh_repair(const struct oh_damage_state *s, struct oh_region delta,
          uint32_t seq, int stride, int format)
{
   for (int i = 0; seq && delta.count && i < s->valid; ++i) {
      const struct oh_presentation *p = &s->history[i];
      if (p->seq == seq) {
         if (p->stride == stride && p->format == format)
            return delta;
         break;
      }
      if (!p->delta.count || p->delta.count > 32 - delta.count)
         break;
      for (int j = 0; j < p->delta.count; ++j)
         delta.boxes[delta.count++] = p->delta.boxes[j];
   }
   return (struct oh_region){0};
}

static inline void
oh_presented(struct oh_damage_state *s, struct oh_region delta,
             uint32_t seq, int stride, int format)
{
   if (s->valid < 6)
      ++s->valid;
   memmove(s->history + 1, s->history, (s->valid - 1) * sizeof s->history[0]);
   s->history[0] = (struct oh_presentation){seq, stride, format, delta};
}

// Some commercial producers submit ordinary swaps with no damage hints.
// Compare the retained CPU raster, never read a write-only NativeBuffer.
// Trim in cache lines, ignoring row padding. Merge adjacent scanlines into
// one conservative rectangle to bound callback and queue overhead.
static inline struct oh_region
oh_stage_diff(int width, int height, char *dst, int pitch,
              const char *src, int src_pitch)
{
   const int bytes = width * 4;
   int left = bytes, right = 0, first = height, last = 0;
   for (int y = 0; y < height; ++y) {
      const char *in = src + y * src_pitch;
      char *out = dst + y * pitch;
      if (!memcmp(in, out, bytes))
         continue;
      int l = 0, r = bytes;
      while (r - l >= 64 && !memcmp(in + l, out + l, 64))
         l += 64;
      while (r - l >= 64 && !memcmp(in + r - 64, out + r - 64, 64))
         r -= 64;
      memcpy(out + l, in + l, r - l);
      if (left > l) left = l;
      if (right < r) right = r;
      if (first > y) first = y;
      last = y;
   }
   // Identical frames still need a queue submission. Do not claim a fake
   // dirty pixel. No region also covers the full-screen change case.
   if (!right || (left == 0 && right == bytes && first == 0 && last == height-1))
      return (struct oh_region){0};
   return (struct oh_region){1, {{left/4, first, (right-left)/4, last-first+1}}};
}
