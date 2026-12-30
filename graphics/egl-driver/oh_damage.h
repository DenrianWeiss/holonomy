#pragma once
#include <stdint.h>
#include <string.h>

// Top-left origin. No boxes denotes the conservative full-frame fallback.
// Negative count is internal only: the retained image is byte-identical.
#define OH_UNCHANGED (-1)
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

static inline struct oh_box
oh_read_bounds(const struct oh_region *r)
{
   if (r->count < 1 || r->count > 32)
      return (struct oh_box){0};
   struct oh_box b = r->boxes[0];
   int right = b.x + b.w, bottom = b.y + b.h;
   for (int i = 1; i < r->count; ++i) {
      struct oh_box a = r->boxes[i];
      if (a.x < b.x) b.x = a.x;
      if (a.y < b.y) b.y = a.y;
      if (a.x+a.w > right) right = a.x+a.w;
      if (a.y+a.h > bottom) bottom = a.y+a.h;
   }
   b.w = right-b.x;
   b.h = bottom-b.y;
   return (int64_t)b.w*b.h <= 131072 ? b : (struct oh_box){0};
}

// Only compact the private repair list. All source pixels belong to the
// current raster, so copying the bounding box is safe when no more costly
// than separate row copies. Do not alter producer damage or buffer age.
static inline struct oh_region
oh_compact_repair(struct oh_region r)
{
   for (int i = 0; i < r.count; ++i) {
      struct oh_box *a = &r.boxes[i];
      for (int j = i + 1; j < r.count;) {
         struct oh_box b = r.boxes[j];
         int x = a->x < b.x ? a->x : b.x, y = a->y < b.y ? a->y : b.y;
         int right = a->x + a->w, bottom = a->y + a->h;
         if (right < b.x + b.w) right = b.x + b.w;
         if (bottom < b.y + b.h) bottom = b.y + b.h;
         if ((int64_t)(right-x)*(bottom-y) <= (int64_t)a->w*a->h + (int64_t)b.w*b.h) {
            *a = (struct oh_box){x, y, right-x, bottom-y};
            r.boxes[j] = r.boxes[--r.count];
            j = i + 1;
         } else {
            ++j;
         }
      }
   }
   return r;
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
            return oh_compact_repair(delta);
         break;
      }
      if (p->delta.count == OH_UNCHANGED)
         continue;
      if (delta.count == OH_UNCHANGED)
         delta.count = 0;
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
   if (!right)
      return (struct oh_region){.count = OH_UNCHANGED};
   if (left == 0 && right == bytes && first == 0 && last == height-1)
      return (struct oh_region){0};
   return (struct oh_region){1, {{left/4, first, (right-left)/4, last-first+1}}};
}
