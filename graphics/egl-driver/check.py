"""Validate AArch64 identities, DRI frontends and chosen Gallium backends."""
from pathlib import Path
import os
import re
import subprocess
import sys

tools, base = map(Path, sys.argv[1:])
exports = {
    'libEGL_impl.so': ['eglInitialize', 'eglGetDisplay', 'eglGetPlatformDisplay', 'eglCreatePbufferSurface',
                       'eglGetProcAddress', 'eglMakeCurrent', 'eglCreateContext', 'eglSwapBuffers'],
    'libGLESv1_impl.so': ['glGetString', 'glClear', 'glMatrixMode'],
    'libGLESv2_impl.so': ['glGetString', 'glClear', 'glReadPixels', 'glCreateShader', 'glBindVertexArray'],
    'libGLESv3_impl.so': ['glReadPixels', 'glGetStringi', 'glBindVertexArray'],
    'libgallium_dri.so': ['__emutls_v._mesa_glapi_tls_Dispatch', '__emutls_v._mesa_glapi_tls_Context',
                           '_mesa_glapi_get_dispatch', '_mesa_glapi_set_dispatch'],
    'probe': [],
}
system = {'libc.so', 'libc++_shared.so', 'libc++.so', 'libz.so', 'libm.so', 'libdl.so'}
for name, expected in exports.items():
    path = base / name
    elf = subprocess.check_output([tools/'llvm-readelf', '-hd', path], text=True)
    if not re.search(r'Machine:\s+AArch64', elf):
        raise ValueError(f'{name} is not AArch64')
    imports = set(re.findall(r'NEEDED.*?\[(.*?)\]', elf))
    if not imports or imports - (system | exports.keys()):
        raise ValueError(f'{name} unexpected dependencies {sorted(imports)}')
    if name == 'probe' and not {'libEGL_impl.so', 'libGLESv2_impl.so'} <= imports:
        raise ValueError('probe must link to the standalone implementation')
    if name.endswith('_impl.so') and 'libgallium_dri.so' not in imports:
        raise ValueError(f'{name} missing Gallium dependency')
    if name == 'libgallium_dri.so' and not base.name.startswith('egl-virgl') and b'softpipe\0' not in path.read_bytes():
        raise ValueError('missing softpipe renderer')
    if name == 'libgallium_dri.so' and base.name.startswith('egl-virgl'):
        payload = path.read_bytes()
        symbols = subprocess.check_output([tools/'llvm-nm', path], text=True)
        local = {s.split()[-1] for s in symbols.splitlines() if s.strip()}
        required = {'virgl_vtest_winsys_wrap', 'virgl_drm_screen_create',
                    'virtio_gpu_driver_descriptor', 'drisw_init_screen',
                    'drisw_swap_buffers', 'drisw_flush_frontbuffer'}
        # refresh.py can recheck an existing driver outside its build environment.
        gpu_only = 'softpipe_create_screen' not in local
        if 'FL_VIRGL_ONLY' in os.environ and gpu_only != (os.environ['FL_VIRGL_ONLY'] == '1'):
            raise ValueError('unexpected Gallium backend selection')
        if gpu_only:
            cpu = {s for s in local if s.startswith(('softpipe_', 'llvmpipe_'))}
            if cpu or b'fallback=softpipe' in payload:
                raise ValueError('unexpected CPU rasterizer or fallback')
        else:
            required.add('softpipe_create_screen')
        if required - local:
            raise ValueError(f'missing Gallium entry points: {sorted(required-local)}')
        rs = '-rs-' in base.name
        lz4 = '-lz4-' in base.name
        if lz4 != (b'fl-rs-lz4-v0' in payload):
            raise ValueError('wrong LZ4 protocol tag')
        delta = '-delta-' in base.name
        if delta != (b'fl-rs-delta-v0' in payload):
            raise ValueError('wrong delta protocol tag')
        cache = '-duplex-' in base.name
        if cache != (b'fl-rs-duplex-v0' in payload):
            raise ValueError('wrong duplex protocol tag')
        sparse = '-sparse-' in base.name
        if sparse != (b'fl-rs-sparse-v0' in payload):
            raise ValueError('wrong sparse protocol tag')
        compressed = sparse or cache or delta or lz4 or '-zlib' in base.name
        duplex = sparse or cache or delta or lz4 or '-zlib2-' in base.name
        marker = b'virgl-only ready' if gpu_only else b'render_service virpipe ready'
        if rs != (marker in payload):
            raise ValueError('wrong RenderService selection policy')
        if not rs and any(s not in payload for s in (b'VTEST_SOCKET_NAME', b'/dev/dri/renderD128')):
            raise ValueError('missing explicit vtest or DRM transport')
        expected_tag = b'fl-rs-zlib2-v0' if duplex else b'fl-rs-zlib-v0'
        if duplex and 'compress2' not in local:
            raise ValueError('missing vtest upload codec')
        if compressed != (expected_tag in payload and 'uncompress' in local):
            raise ValueError('wrong vtest readback framing')
        print('PASS Gallium drisw, virtio_gpu, virpipe', 'softpipe', not gpu_only,
              'RS-only', rs and not gpu_only, 'zlib', compressed)
    if name.startswith('lib') and re.findall(r'SONAME.*?\[(.*?)\]', elf) != [path.resolve().name]:
        raise ValueError(f'missing SONAME for {name}')
    if expected:
        symbols = subprocess.check_output([tools/'llvm-nm', '-D', '--defined-only', path], text=True)
        actual = {line.split()[-1].split('@')[0] for line in symbols.splitlines() if line.strip()}
        missing = set(expected) - actual
        if missing:
            raise ValueError(f'{name} missing {sorted(missing)}')
    print('PASS', name, 'AArch64', len(expected), 'exports checked, needs', sorted(imports))
