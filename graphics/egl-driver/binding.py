"""Patch the private Mesa tree before full or incremental OHOS builds."""
def install_binding(root):
    source = root / 'src/egl/drivers/dri2/egl_dri2.c'
    text = source.read_text()
    marker = '   if (old_ctx == ctx && old_dsurf == dsurf && old_rsurf == rsurf) {'
    hook = '''   /* RS sets producer size and usage between creation and first binding.
    * Ownership has been checked, but no DRI binding was changed yet. */
   extern bool fl_oh_bind_window(_EGLSurface *);
   if (disp->Platform == _EGL_PLATFORM_OHOS &&
       (!fl_oh_bind_window(dsurf) ||
        (rsurf != dsurf && !fl_oh_bind_window(rsurf)))) {
      _EGLContext *tmp_ctx;
      _eglBindContext(old_ctx, old_dsurf, old_rsurf, &tmp_ctx, &tmp_dsurf,
                      &tmp_rsurf);
      _eglPutSurface(tmp_dsurf);
      _eglPutSurface(tmp_rsurf);
      _eglPutContext(tmp_ctx);
      _eglPutSurface(old_dsurf);
      _eglPutSurface(old_rsurf);
      _eglPutContext(old_ctx);
      return _eglError(EGL_BAD_NATIVE_WINDOW, "eglMakeCurrent");
   }

'''
    if hook + marker not in text:
        if text.count(marker) != 1:
            raise ValueError('unexpected Mesa eglMakeCurrent implementation')
        source.write_text(text.replace(marker, hook + marker))

    platform = root / 'src/egl/drivers/dri2/platform_surfaceless.c'
    text = platform.read_text()
    if '.query_buffer_age = oh_buffer_age' not in text:
        marker = '   .swap_buffers = oh_swap,'
        setup = '   dri2_dpy->vtbl = &dri2_surfaceless_display_vtbl;'
        if text.count(marker) != 1 or text.count(setup) != 1:
            raise ValueError('unexpected Mesa OHOS surface hooks')
        text = text.replace(marker, marker + """
   .swap_buffers_with_damage = oh_swap_damage,
   .query_buffer_age = oh_buffer_age,""")
        platform.write_text(text.replace(setup, setup + """
   if (disp->Platform == _EGL_PLATFORM_OHOS) {
      disp->Extensions.EXT_buffer_age = EGL_TRUE;
      disp->Extensions.EXT_swap_buffers_with_damage = EGL_TRUE;
   }"""))

    # Softpipe has no pipe_screen::set_damage_region. Preserve the producer
    # hint on the EGL surface and apply it at swrast staging + native swap.
    from pathlib import Path
    header = source.with_suffix('.h')
    damage = Path(__file__).with_name('oh_damage.h')
    (source.parent / damage.name).write_bytes(damage.read_bytes())
    def patch(file, old, new, count=1):
        text = file.read_text()
        if new in text:
            return
        if text.count(old) != count:
            raise ValueError(f'unexpected Mesa implementation of {old}')
        file.write_text(text.replace(old, new))

    patch(header, 'struct dri2_egl_surface {', '#include "oh_damage.h"\nstruct dri2_egl_surface {')
    patch(header, '   bool oh_frame_ready;', '''   bool oh_frame_ready;
   struct oh_damage_state oh_damage;''')
    patch(platform, '      disp->Extensions.EXT_buffer_age = EGL_TRUE;', '''      disp->Extensions.EXT_buffer_age = EGL_TRUE;
      disp->Extensions.KHR_partial_update = EGL_TRUE;''')
    patch(source, '   if (ret && disp->Extensions.KHR_partial_update)',
          '''   if (ret && disp->Extensions.KHR_partial_update &&
       disp->Platform != _EGL_PLATFORM_OHOS)''', 3)
    patch(source, '   dri_set_damage_region(drawable, n_rects, rects);', '''   if (disp->Platform == _EGL_PLATFORM_OHOS)
      dri2_egl_surface(surf)->oh_damage.pending =
         oh_from_egl(surf->Width, surf->Height, rects, n_rects);
   else
      dri_set_damage_region(drawable, n_rects, rects);''')
    marker = '      dri2_surf->oh_frame_ready = x == 0 && y == 0 && w >= width && h >= height;'
    patch(source, marker, marker + '''
      if (dri2_surf->oh_frame_ready && dri2_surf->oh_damage.detect && bpp == 4) {
         dri2_surf->oh_damage.staged =
            oh_stage_diff(width, height, dst, dst_stride, src, src_stride);
         return;
      }
      const struct oh_region *dirty = &dri2_surf->oh_damage.staged;
      if (dri2_surf->oh_frame_ready && dirty->count && bpp == 4) {
         for (int i = 0; i < dirty->count; ++i) {
            struct oh_box b = dirty->boxes[i];
            for (int row = b.y; row < b.y + b.h; ++row)
               memcpy(dst + row * dst_stride + b.x * 4,
                      src + row * src_stride + b.x * 4, b.w * 4);
         }
         return;
      }''')
