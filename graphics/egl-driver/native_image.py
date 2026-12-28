"""OHOS native image support in the private, softpipe-only Mesa build."""

units = ['frontends/dri/drisw.c', 'winsys/sw/dri/dri_sw_winsys.c',
         'drivers/softpipe/sp_screen.c', 'drivers/softpipe/sp_texture.c',
         'drivers/softpipe/sp_draw_arrays.c']


def install_images(root):
    def edit(name, before, after):
        path = root / 'src' / name
        text = path.read_text()
        if after in text:
            return
        if text.count(before) != 1:
            raise ValueError('unexpected Mesa native image source: ' + name)
        path.write_text(text.replace(before, after))

    egl = 'egl/drivers/dri2/egl_dri2.c'
    marker = '   case EGL_GL_RENDERBUFFER_KHR:\n      return dri2_create_image_khr_renderbuffer'
    edit(egl, marker, '''   case 0x34E1: { /* EGL_NATIVE_BUFFER_OHOS */
      extern void fl_oh_image_result(bool);
      extern int fl_oh_image(void *, int *, int *, int *, int *, int *, int *, int *, bool *);
      int width, height, fds[3], pitches[3], offsets[3], layout, matrix;
      bool full;
      if (disp->Platform != _EGL_PLATFORM_OHOS || !buffer)
         return _eglError(EGL_BAD_PARAMETER, "OHOS native image"), NULL;
      for (const EGLint *p = attr_list; p && *p != EGL_NONE; p += 2) {
         if (*p != EGL_IMAGE_PRESERVED_KHR || (p[1] != EGL_TRUE && p[1] != EGL_FALSE))
            return _eglError(EGL_BAD_PARAMETER, "OHOS image attribute"), NULL;
      }
      int planes = fl_oh_image(buffer, &width, &height, fds, pitches, offsets, &layout, &matrix, &full);
      if (!planes)
         return _eglError(EGL_BAD_PARAMETER, "OHOS image layout"), NULL;
      static const int formats[] = { DRM_FORMAT_ABGR8888, DRM_FORMAT_XBGR8888,
                                     DRM_FORMAT_ARGB8888, DRM_FORMAT_XRGB8888,
                                     DRM_FORMAT_NV12, DRM_FORMAT_NV21,
                                     DRM_FORMAT_YUV420, DRM_FORMAT_YVU420 };
      static const enum __DRIYUVColorSpace spaces[] = {
         __DRI_YUV_COLOR_SPACE_ITU_REC601, __DRI_YUV_COLOR_SPACE_ITU_REC709,
         __DRI_YUV_COLOR_SPACE_ITU_REC2020,
      };
      unsigned error = __DRI_IMAGE_ERROR_SUCCESS;
      struct dri_image *image = dri2_from_dma_bufs(
         dri2_egl_display(disp)->dri_screen_render_gpu, width, height, formats[layout],
         DRM_FORMAT_MOD_LINEAR, fds, planes, pitches, offsets,
         planes > 1 ? spaces[matrix] : __DRI_YUV_COLOR_SPACE_UNDEFINED,
         planes > 1 ? (full ? __DRI_YUV_FULL_RANGE : __DRI_YUV_NARROW_RANGE)
                    : __DRI_YUV_RANGE_UNDEFINED,
         0, 0, 0, &error, NULL);
      fl_oh_image_result(image != NULL);
      if (!image)
         return _eglError(egl_error_from_dri_image_error(error), "OHOS image import"), NULL;
      return dri2_create_image_from_dri(disp, image);
   }
''' + marker)
    # Only the private software winsys can map these buffers. No DRM PRIME
    # capabilities or modifier extensions are advertised to applications.
    edit('gallium/' + units[0], '   return pscreen;', '''   if (pscreen && screen->fd == -1)
      screen->dmabuf_import = true;
   return pscreen;''')
    sw = 'gallium/' + units[1]
    edit(sw, '   bool unbacked;', '   bool unbacked;\n   bool imported;')
    edit(sw, '   if (dri_sw_dt->unbacked) {}', '''   if (dri_sw_dt->imported) {
      munmap(dri_sw_dt->data, dri_sw_dt->size);
   } else if (dri_sw_dt->unbacked) {}''')
    marker = '   int fd = os_dupfd_cloexec(whandle->handle);'
    edit(sw, marker, '''   if (whandle->type == WINSYS_HANDLE_TYPE_FD) {
      /* Keep the shared mapping for the entire texture lifetime, including
       * after eglDestroyImageKHR. Never substitute the local aligned pitch. */
      unsigned row = util_format_get_stride(templ->format, templ->width0);
      if (!row || !templ->height0 || whandle->stride < row)
         return NULL;
      uint64_t bytes = (uint64_t)whandle->stride * (templ->height0 - 1) +
                       whandle->offset + row;
      if (bytes > INT32_MAX)
         return NULL;
      struct dri_sw_displaytarget *target = CALLOC_STRUCT(dri_sw_displaytarget);
      if (!target)
         return NULL;
      void *base = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, whandle->handle, 0);
      if (base == MAP_FAILED) {
         FREE(target);
         return NULL;
      }
      target->format = templ->format;
      target->width = templ->width0;
      target->height = templ->height0;
      *stride = target->stride = whandle->stride;
      target->size = bytes;
      target->data = base;
      target->mapped = (uint8_t *)base + whandle->offset;
      target->fd = target->shmid = -1;
      target->unbacked = target->imported = true;
      return (struct sw_displaytarget *)target;
   }
''' + marker)

    # Multi-plane YUV is lowered into ordinary R8 / RG8 sampler views
    # by the Mesa state tracker. Softpipe does not sample native planes.
    edit('gallium/' + units[2], '   if (sample_count > 1)',
         '''   if (util_format_get_num_planes(format) > 1)
      return false;

   if (sample_count > 1)''')
    edit('gallium/' + units[3], '   if (!spr->dt)\n      goto fail;\n\n   return &spr->base;',
         '''   if (!spr->dt)
      goto fail;

   if (whandle->type == WINSYS_HANDLE_TYPE_FD)
      spr->base.bind |= PIPE_BIND_SHARED;
   return &spr->base;''')
    draw = 'gallium/' + units[4]
    edit(draw, '#include "sp_screen.h"', '#include "sp_screen.h"\n#include "sp_tex_tile_cache.h"')
    edit(draw, '   /* draw! */', '''   /* The producer can rewrite a queued DMA buffer between acquisitions
    * without changing the EGLImage or rebinding its texture. */
   for (unsigned shader = 0; shader < ARRAY_SIZE(sp->tex_cache); ++shader) {
      for (unsigned j = 0; j < sp->num_sampler_views[shader]; ++j) {
         struct pipe_sampler_view *view = sp->sampler_views[shader][j];
         if (view && (view->texture->bind & PIPE_BIND_SHARED))
            sp_flush_tex_tile_cache(sp->tex_cache[shader][j]);
      }
   }
   /* draw! */''')
