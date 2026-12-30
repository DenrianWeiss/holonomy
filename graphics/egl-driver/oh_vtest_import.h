// SPDX-License-Identifier: MIT
// Included by the Mesa vtest winsys. The guest DMA file belongs to the
// producer. Keep the mapping alive after EGLImage destruction and upload
// changed rows before a command buffer samples this resource.
#include <time.h>
#include "frontend/winsys_handle.h"
#include "oh_virgl.h"

static uint32_t
fl_vtest_storage(struct virgl_winsys *vws, struct virgl_hw_res *res)
{
   return res->size;
}

static struct virgl_hw_res *
fl_vtest_import(struct virgl_winsys *vws, struct winsys_handle *handle,
                struct pipe_resource *templ, uint32_t *plane, uint32_t *stride,
                uint32_t *offset, uint64_t *modifier, uint32_t *blob_mem)
{
   if (!templ || !handle || handle->type != WINSYS_HANDLE_TYPE_FD ||
       (templ->target != PIPE_TEXTURE_2D && templ->target != PIPE_TEXTURE_RECT) ||
       !templ->width0 || !templ->height0 || templ->last_level ||
       templ->nr_samples > 1 || templ->array_size != 1 || templ->depth0 != 1 ||
       util_format_get_num_planes(templ->format) != 1 ||
       util_format_get_blockheight(templ->format) != 1)
      return NULL;
   unsigned row = util_format_get_stride(templ->format, templ->width0);
   uint64_t bytes = (uint64_t)handle->stride * (templ->height0 - 1) + handle->offset + row;
   if (!row || handle->stride < row || bytes > INT32_MAX)
      return NULL;
   struct virgl_vtest_winsys *ws = virgl_vtest_winsys(vws);
   struct fl_slot_key key = {0};
   if (FL_VTEST_SPARSE && !ws->protocol_version && !handle->offset &&
       templ->target == PIPE_TEXTURE_2D &&
       (templ->format == PIPE_FORMAT_R8G8B8A8_UNORM || templ->format == PIPE_FORMAT_B8G8R8A8_UNORM))
      key = fl_slot_key(handle->handle, templ->width0, templ->height0,
                        handle->stride, templ->format);
   FL_VTEST_GUARD(ws);
   bool found;
   struct fl_slot *slot = fl_slot_find(&ws->slots, key, &found);
   if (found) {
      struct virgl_hw_res *shared = NULL;
      virgl_vtest_resource_reference(vws, &shared, slot->texture);
      *plane = *stride = *offset = *blob_mem = 0;
      *modifier = 0;
      if (ws->fl_reads <= 2048)
         fl_virgl_trace("slot reimport");
      return shared;
   }
   void *base = os_mmap(NULL, bytes, PROT_READ, MAP_SHARED, handle->handle, 0);
   if (base == MAP_FAILED)
      return NULL;
   struct virgl_hw_res *res = virgl_vtest_winsys_resource_create(
      vws, templ->target, NULL, templ->format, VIRGL_BIND_SAMPLER_VIEW,
      templ->width0, templ->height0, 1, 1, 0, 0, 0, row * templ->height0);
   if (!res) {
      os_munmap(base, bytes);
      return NULL;
   }
   *plane = *stride = *offset = *blob_mem = 0;
   *modifier = 0;
   res->oh_base = base;
   res->oh_bytes = bytes;
   res->oh_stride = handle->stride;
   res->oh_offset = handle->offset;
   if (slot) {
      virgl_vtest_resource_reference(vws, &slot->texture, res);
      slot->key = key;
      slot->used = ++ws->slots.clock;
   }
   return res;
}

#if FL_VTEST_SPARSE
static bool
fl_gpu_resolve(struct virgl_vtest_winsys *stream, struct virgl_hw_res *res,
               unsigned src, unsigned sf)
{
   unsigned df = res->format;
   bool swap = sf != df;
   if (swap) {
      uint32_t cmd[] = {
         VIRGL_CMD0(VIRGL_CCMD_BLIT, 0, VIRGL_CMD_BLIT_SIZE),
         VIRGL_CMD_BLIT_S0_MASK(15), 0, 0,
         res->res_handle, 0, pipe_to_virgl_format(df), 0, 0, 0, res->width, res->height, 1,
         src, 0, pipe_to_virgl_format(sf), 0, 0, 0, res->width, res->height, 1
      };
      return !virgl_vtest_submit_cmd(stream, cmd, sizeof cmd / sizeof *cmd);
   }
   uint32_t cmd[] = {
      VIRGL_CMD0(VIRGL_CCMD_RESOURCE_COPY_REGION, 0, VIRGL_CMD_RESOURCE_COPY_REGION_SIZE),
      res->res_handle, 0, 0, 0, 0, src, 0, 0, 0, 0, res->width, res->height, 1
   };
   return !virgl_vtest_submit_cmd(stream, cmd, sizeof cmd / sizeof *cmd);
}
#endif

static void
fl_vtest_refresh(struct virgl_winsys *vws, struct virgl_hw_res *res)
{
   if (!res || !res->oh_base)
      return;
   unsigned row = util_format_get_stride(res->format, res->width);
   unsigned first = res->height, end = 0;
   unsigned left = row, right = 0;
   // Only single-pixel blocks permit byte-to-pixel conversion below.
   unsigned bpp = util_format_get_stride(res->format, 1);
   bool trim = FL_VTEST_DELTA && res->oh_uploaded && bpp &&
               (uint64_t)bpp * res->width == row && !virgl_vtest_winsys(vws)->protocol_version;
   for (unsigned y = 0; y < res->height; ++y) {
      const char *src = (char *)res->oh_base + res->oh_offset + y * res->oh_stride;
      char *dst = (char *)res->ptr + y * row;
      if (res->oh_uploaded && !memcmp(src, dst, row))
         continue;
      unsigned l = 0, r = row;
      if (trim) {
         unsigned step = bpp*16;
         while (left-l >= step && !memcmp(src+l, dst+l, step)) l += step;
         while (r-right >= step && r-l >= step && !memcmp(src+r-step, dst+r-step, step)) r -= step;
         while (l < left && !memcmp(src+l, dst+l, bpp)) l += bpp;
         while (r > right && r > l && !memcmp(src+r-bpp, dst+r-bpp, bpp)) r -= bpp;
      }
      if (l < left) left = l;
      if (r > right) right = r;
      memcpy(dst+l, src+l, r-l);
      if (first > y) first = y;
      end = y + 1;
   }
   if (res->oh_published) {
      if (res->oh_published <= 2048) {
         char note[96];
         snprintf(note, sizeof note, "consume n=%u dst=%u direct=%u",
                  res->oh_published, res->res_handle, first >= end);
         fl_virgl_trace(note);
      }
      res->oh_published = 0;
   }
   if (first < end) {
#if FL_VTEST_SPARSE
      // The CPU shadow now includes all row edits, including padding
      // removal. Only an exact full match may substitute a GPU copy.
      struct virgl_vtest_winsys *stream = virgl_vtest_winsys(vws);
      unsigned bytes = row * res->height;
      if (!stream->protocol_version && (bytes == 8294400 || bytes == 14745600)) {
         uint64_t start = 0;
         struct timespec ts;
         if (stream->fl_reads <= 2048 && !clock_gettime(CLOCK_MONOTONIC, &ts))
            start = (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
         unsigned src = stream->fl_copy_source;
         unsigned sf = stream->fl_copy_format, df = res->format;
         bool swap = sf != df;
         bool equal = src && src != res->res_handle && stream->fl_previous_size == bytes &&
                      stream->fl_copy_width == res->width && stream->fl_copy_height == res->height &&
                      (sf == PIPE_FORMAT_R8G8B8A8_UNORM || sf == PIPE_FORMAT_B8G8R8A8_UNORM) &&
                      (df == PIPE_FORMAT_R8G8B8A8_UNORM || df == PIPE_FORMAT_B8G8R8A8_UNORM);
         if (equal && !swap)
            equal = !memcmp(stream->fl_previous, res->ptr, bytes);
         if (equal && swap) {
            const uint8_t *a = stream->fl_previous, *b = res->ptr;
            // Reduce a page of pixels at once so the compiler can use
            // SIMD, without reading past a final partial page.
            for (unsigned base = 0; base < bytes; base += 4096) {
               unsigned len = bytes-base < 4096 ? bytes-base : 4096;
               uint32_t diff = 0;
               for (unsigned i = 0; i < len; i += 4) {
                  uint32_t x, y;
                  memcpy(&x, a+base+i, 4);
                  memcpy(&y, b+base+i, 4);
                  uint32_t rb = ((x >> 16) ^ x) & 255;
                  diff |= x ^ y ^ rb ^ (rb << 16);
               }
               if (diff) {
                  equal = false;
                  break;
               }
            }
         }
         if (start && !clock_gettime(CLOCK_MONOTONIC, &ts)) {
            uint64_t now = (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
            char msg[126];
            snprintf(msg, sizeof msg, "import n=%u src=%u dst=%u fmt=%u equal=%u gpu=%u bytes=%u check=%llu",
                     stream->fl_reads, src, res->res_handle, res->format, equal, equal,
                     (end-first)*(right-left), (unsigned long long)(now-start));
            fl_virgl_trace(msg);
         }
         if (equal) {
            res->oh_uploaded = fl_gpu_resolve(stream, res, src, sf);
            return;
         }
      }
#endif
      struct pipe_box box;
      // v0 uses the box origin on the host and an inline payload. A
      // subrectangle with the old pitch would overrun the last source row.
      unsigned pitch = right - left;
      if (trim && pitch < row && pitch <= row - row/4) {
         unsigned size = pitch * (end-first);
         char *packed = malloc(size);
         if (packed) {
            for (unsigned y=first; y<end; ++y)
               memcpy(packed+(y-first)*pitch, (char *)res->ptr+y*row+left, pitch);
            struct virgl_vtest_winsys *ws = virgl_vtest_winsys(vws);
            u_box_2d(left/bpp, first, pitch/bpp, end-first, &box);
            int rc = virgl_vtest_send_transfer_put(ws, res->res_handle, 0, pitch, 0, &box, size, 0);
            if (!rc)
               rc = virgl_vtest_send_transfer_put_data(ws, packed, size);
            free(packed);
            res->oh_uploaded = rc == (int)size;
            return;
         }
      }
      u_box_2d(0, first, res->width, end - first, &box);
      virgl_vtest_transfer_put(vws, res, &box, row, 0, first * row, 0);
      res->oh_uploaded = true;
   }
}
