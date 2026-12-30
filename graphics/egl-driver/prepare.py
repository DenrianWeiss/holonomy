"""Adapt Meson library names only in the disposable build tree."""
from pathlib import Path

import sys
root = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/egl-src')
if root not in (Path('out/egl-src'), Path('out/egl-virgl-src')):
    raise ValueError('expected a private build path')
if root.is_symlink() or root.resolve() == Path('mesa3d').resolve():
    raise ValueError('expected an independent source tree')
# Keep the software-window DRI loader (drisw) for the virgl vtest winsys.
# Its presence does not select or link either CPU rasterizer.
edit_root = root / 'meson.build'
meson = edit_root.read_text()
original = 'with_gallium_swrast = with_gallium_softpipe or with_gallium_llvmpipe'
if original + '\n' in meson:
    edit_root.write_text(meson.replace(original + '\n', original + ' or with_gallium_virgl\n'))
elif original + ' or with_gallium_virgl\n' not in meson:
    raise ValueError('unexpected Gallium DRI selection')
for api in (1, 2):
    name = 'GLESv1_CM' if api == 1 else 'GLESv2'
    file = root / f'src/mapi/es{api}api/meson.build'
    src = file.read_text()
    if f"'GLESv{api}_impl'," in src:
        continue
    before = f"'{name}' + get_option('gles-lib-suffix')"
    if before not in src:
        raise ValueError('unexpected Mesa GLES layout')
    src = src.replace(before, f"'GLESv{api}_impl'")
    target, rest = src.split('pkg.generate(', 1)
    lines = target.splitlines(keepends=True)
    # The OpenHarmony EGL wrapper opens unversioned driver filenames.
    lines = [line for line in lines if not line.strip().startswith(('soversion ', 'darwin_versions ', 'version :'))]
    file.write_text(''.join(lines) + 'pkg.generate(' + rest)

# OHOS Clang lowers exported TLS variables to emutls descriptors.
# Preserve a single per-thread dispatch table shared by EGL and GLES.
file = root / 'src/gallium/targets/dri/dri.sym.in'
src = file.read_text()
for variable in ('_mesa_glapi_tls_Dispatch', '_mesa_glapi_tls_Context'):
    marker = f'{variable};'
    if marker not in src:
        raise ValueError('unexpected Mesa TLS exports')
    if f'__emutls_v.{marker}' not in src:
        src = src.replace(marker, marker + f'\n                __emutls_v.{marker}')
if file.read_text() != src:
    file.write_text(src)

# Keep explicit EGL_PLATFORM_SURFACELESS_MESA separate from the OHOS default.
def edit(filename, before, after):
    file = root / 'src/egl' / filename
    source = file.read_text()
    if after in source:
        return
    if source.count(before) != 1:
        raise ValueError(f'unexpected {filename} layout for {before}')
    file.write_text(source.replace(before, after))


edit('main/egldisplay.c', 'detected_platform = _EGL_NATIVE_PLATFORM;',
     'detected_platform = _EGL_PLATFORM_OHOS;')
edit('drivers/dri2/egl_dri2.c', 'ret = dri2_initialize_ohos(disp);',
     'disp->Options.ForceSoftware = true;\n      ret = dri2_initialize_surfaceless(disp);')

dri = 'drivers/dri2/'
dest = root / 'src/egl' / dri / 'oh_window.h'
content = Path(__file__).with_name('oh_window.h').read_bytes()
if len(sys.argv)>2 and sys.argv[2] == 'virgl-rs-sparse':
    content = b'#define FL_OH_SMALL_DAMAGE 1\n#define FL_OH_SLOTS 1\n' + content
if not dest.exists() or dest.read_bytes() != content:
    dest.write_bytes(content)
edit(dri + 'egl_dri2.h', 'char *swrast_device_buffer;', 'char *swrast_device_buffer;\n   bool oh_frame_ready;')
edit(dri + 'egl_dri2.c', '      char *dst = dri2_surf->swrast_device_buffer;',
     '''      char *dst = dri2_surf->swrast_device_buffer;
      dri2_surf->oh_frame_ready = x == 0 && y == 0 && w >= width && h >= height;''')
edit(dri + 'egl_dri2.c', '''      dri2_conf = dri2_add_config(disp, dri2_dpy->driver_configs[i],
                                  EGL_PBUFFER_BIT, NULL);''',
     '''      enum pipe_format linear = util_format_linear(gl_config->color_format);
      bool oh_window = disp->Platform == _EGL_PLATFORM_OHOS &&
          (linear == PIPE_FORMAT_R8G8B8A8_UNORM || linear == PIPE_FORMAT_B8G8R8A8_UNORM);
      dri2_conf = dri2_add_config(disp, dri2_dpy->driver_configs[i],
                                  EGL_PBUFFER_BIT | (oh_window ? EGL_WINDOW_BIT : 0), NULL);''')
src = dri + 'platform_surfaceless.c'
edit(src, '#include "dri_util.h"', '#include "dri_util.h"\n#include "oh_window.h"')
edit(src, '_EGLConfig *conf, const EGLint *attrib_list)', '_EGLConfig *conf, const EGLint *attrib_list, void *window)')
edit(src, 'false, NULL))\n      goto cleanup_surface;', '''false, window))
      goto cleanup_surface;
   attached = window && oh_attach(&dri2_surf->base);
   if (window && !attached) {
      _eglError(EGL_BAD_NATIVE_WINDOW, "OHOS native window setup");
      goto cleanup_surface;
   }''')
edit(src, '   const struct dri_config *config;', '   const struct dri_config *config;\n   bool attached = false;')
edit(src, 'cleanup_surface:\n   free(dri2_surf);', 'cleanup_surface:\n   if (attached) oh.unref(window);\n   free(dri2_surf);')
edit(src, '   surfaceless_free_images(dri2_surf);', '''   if (surf->NativeSurface) oh.unref(surf->NativeSurface);
   surfaceless_free_images(dri2_surf);''')
edit(src, '''                                          attrib_list);
}''', '''                                          attrib_list, NULL);
}

static _EGLSurface *
oh_create_window(_EGLDisplay *disp, _EGLConfig *conf, void *window, const EGLint *attrs)
{
   return dri2_surfaceless_create_surface(disp, EGL_WINDOW_BIT, conf, attrs, window);
}''')
# install_binding adds damage and buffer-age callbacks between swap and
# pbuffer. Do not reinsert the window callbacks on incremental builds.
if '.create_window_surface = oh_create_window,' not in (root/'src/egl'/src).read_text():
    edit(src, '   .create_pbuffer_surface = dri2_surfaceless_create_pbuffer_surface,',
         '''   .create_window_surface = oh_create_window,
   .swap_buffers = oh_swap,
   .create_pbuffer_surface = dri2_surfaceless_create_pbuffer_surface,''')
# Surfaceless getBuffers only supplies a front image. Have drisw allocate
# its own display target for the OHOS window back buffer instead.
edit(src, '   buffers->back = NULL;', '''   buffers->back = NULL;
   if (dri2_surf->base.Type == EGL_WINDOW_BIT)
      return 0;''')

from binding import install_binding
install_binding(root)

from native_image import install_images
install_images(root)

if root.name == 'egl-virgl-src':
    from virgl import install_virgl
    mode = sys.argv[2]
    install_virgl(root, mode.startswith('virgl-rs'),
                  {'virgl-rs-zlib': 1, 'virgl-rs-zlib2': 2, 'virgl-rs-lz4': 3, 'virgl-rs-delta': 4, 'virgl-rs-duplex': 5, 'virgl-rs-sparse': 6}.get(mode, 0))

# Trace only bounded numeric EGL context attributes. Keep eglGetError intact.
marker = '   context = disp->Driver->CreateContext(disp, conf, share, attrib_list);'
edit('main/eglapi.c', 'PUBLIC EGLContext EGLAPIENTRY\neglCreateContext(',
     '''#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
static void
oh_context_report(EGLBoolean ok, _EGLConfig *config, EGLBoolean shared, const EGLint *attrs)
{
#ifdef FL_EGL_BOOT_TRACE
   static unsigned calls;
   unsigned n = __atomic_add_fetch(&calls, 1, __ATOMIC_RELAXED);
   if (n > 12 && (n & (n - 1)))
      return;
   int saved = errno;
   char line[320];
   int used = snprintf(line, sizeof line, "FL_EGL_CTX pid=%d n=%u err=%x config=%d render=%x share=%d attrs=",
                       getpid(), n, ok ? EGL_SUCCESS : _eglGetCurrentThread()->LastError,
                       config ? config->ConfigID : 0, config ? config->RenderableType : 0, shared);
   for (unsigned i = 0; attrs && i < 24 && attrs[i] != EGL_NONE && used > 0 &&
        (unsigned)used < sizeof line - 24; i += 2)
      used += snprintf(line + used, sizeof line - used, "%x/%x,", attrs[i], attrs[i+1]);
   int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
   if (fd >= 0) {
      if (used > 0 && (unsigned)used < sizeof line)
         (void)write(fd, line, used);
      close(fd);
   }
   errno = saved;
#endif
}

PUBLIC EGLContext EGLAPIENTRY
eglCreateContext(''')
edit('main/eglapi.c', marker, marker + '\n   oh_context_report(context != NULL, conf, share != NULL, attrib_list);')

# EGL_EXT_create_context_robustness exposes a reset strategy independently
# of robust buffer access. The latter stays under the driver's normal check.
sp = '../gallium/drivers/softpipe/'
(root/'src/egl'/sp/'oh_reset.h').write_bytes(Path(__file__).with_name('oh_reset.h').read_bytes())
edit(sp+'sp_screen.h', '#include "pipe/p_screen.h"', '#include "pipe/p_screen.h"\n#include "oh_reset.h"')
edit(sp+'sp_screen.h', '   unsigned timestamp;', '   unsigned timestamp;\n   unsigned reset_epoch;')
edit(sp+'sp_screen.c', '   caps->npot_textures = true;', '''   caps->device_reset_status_query = true;
   caps->npot_textures = true;''')
edit(sp+'sp_context.h', '   struct pipe_context pipe;', '   struct pipe_context pipe;\n   unsigned reset_seen;')
marker = 'struct pipe_context *\nsoftpipe_create_context('
edit(sp+'sp_context.c', marker, '''static enum pipe_reset_status
oh_softpipe_reset_status(struct pipe_context *pipe)
{
   return oh_reset_poll(&softpipe_screen(pipe->screen)->reset_epoch,
                        &softpipe_context(pipe)->reset_seen)
             ? PIPE_UNKNOWN_CONTEXT_RESET : PIPE_NO_RESET;
}

''' + marker)
edit(sp+'sp_context.c', '   softpipe->pipe.destroy = softpipe_destroy;', '''   softpipe->reset_seen = oh_reset_epoch(&sp_screen->reset_epoch);
   softpipe->pipe.get_device_reset_status = oh_softpipe_reset_status;
   softpipe->pipe.destroy = softpipe_destroy;''')
edit(sp+'sp_texture.c', '      map = winsys->displaytarget_map(winsys, spr->dt, usage);', '''      int saved_errno = errno;
      errno = 0;
      map = winsys->displaytarget_map(winsys, spr->dt, usage);
      if (!map)
         oh_reset_map_error(&softpipe_screen(pipe->screen)->reset_epoch, errno);
      else
         errno = saved_errno;''')

# Translate only reviewed ESSL input on older ES contexts. Keep the API
# source and the fallback source unchanged. Recompile paths use this same
# point and the cache key always belongs to the actual compiler input.
glsl = '../compiler/glsl/'
(root/'src/egl'/glsl/'oh_shader_compat.h').write_bytes(Path(__file__).with_name('oh_shader_compat.h').read_bytes())
edit(glsl+'glsl_parser_extras.cpp', '#include "util/mesa-blake3.h"',
     '#include "util/mesa-blake3.h"\n#include "oh_shader_compat.h"')
marker = '   /* Note this will be true for shaders the have #include inside comments'
edit(glsl+'glsl_parser_extras.cpp', marker, '''   char adapted[2048];
   blake3_hash adapted_hash;
   if (_mesa_is_gles(ctx) && ctx->Version >= 30 && ctx->Version < 32 &&
       (shader->Stage == MESA_SHADER_VERTEX || shader->Stage == MESA_SHADER_FRAGMENT) &&
       !strncmp(source, "#version 320 es", 15)) {
      // Mesa's disk shader replacement may retain the original digest.
      _mesa_blake3_compute(source, strlen(source), adapted_hash);
      if (oh_text_shader(source, adapted_hash, shader->Stage == MESA_SHADER_FRAGMENT,
                         ctx->Extensions.ARB_blend_func_extended, adapted, sizeof adapted)) {
         source = adapted;
         _mesa_blake3_compute(source, strlen(source), adapted_hash);
         source_blake3 = adapted_hash;
      }
   }

''' + marker)
