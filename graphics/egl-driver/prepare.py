"""Adapt Meson library names only in the disposable build tree."""
from pathlib import Path

import sys
root = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/egl-src')
if root not in (Path('out/egl-src'), Path('out/egl-virgl-src')):
    raise ValueError('expected a private build path')
if root.is_symlink() or root.resolve() == Path('mesa3d').resolve():
    raise ValueError('expected an independent source tree')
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
                  {'virgl-rs-zlib': 1, 'virgl-rs-zlib2': 2, 'virgl-rs-lz4': 3}.get(mode, 0))
