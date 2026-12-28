// SPDX-License-Identifier: MIT
// Included by the Mesa vtest winsys. The guest DMA file belongs to the
// producer. Keep the mapping alive after EGLImage destruction and upload
// changed rows before a command buffer samples this resource.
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
   return res;
}

static void
fl_vtest_refresh(struct virgl_winsys *vws, struct virgl_hw_res *res)
{
   if (!res || !res->oh_base)
      return;
   unsigned row = util_format_get_stride(res->format, res->width);
   unsigned first = res->height, end = 0;
   for (unsigned y = 0; y < res->height; ++y) {
      const char *src = (char *)res->oh_base + res->oh_offset + y * res->oh_stride;
      char *dst = (char *)res->ptr + y * row;
      if (res->oh_uploaded && !memcmp(src, dst, row))
         continue;
      memcpy(dst, src, row);
      if (first > y) first = y;
      end = y + 1;
   }
   if (first < end) {
      struct pipe_box box;
      u_box_2d(0, first, res->width, end - first, &box);
      virgl_vtest_transfer_put(vws, res, &box, row, 0, first * row, 0);
      res->oh_uploaded = true;
   }
}
