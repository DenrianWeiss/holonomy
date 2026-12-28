"""Prepare an additive NativeWindow diagnostic profile or inspect its boot log."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile

from assemble import out, read_index, header, entry

SERVICE = 'egl_window_diag'
BIN = b'/system/bin/egl-window-diag'
CFG = b'/system/etc/init/egl_window_diag.cfg'
EVENT = 'bootevent.renderservice.ready=true'


def config():
    spec = {
        'jobs': [{'name': 'param:' + EVENT, 'condition': EVENT,
                  'cmds': ['start ' + SERVICE]}],
        'services': [{'name': SERVICE, 'path': [BIN.decode()], 'uid': 'shell',
                      'gid': ['shell'], 'secon': 'u:r:shell:s0',
                      'once': 1, 'start-mode': 'condition'}],
    }
    return (json.dumps(spec, indent=2) + '\n').encode()


def augment(data, program):
    old, end, epoch = read_index(data)
    if BIN in old or CFG in old:
        raise ValueError('diagnostic files must be new')
    for name in (b'/system/bin/init', b'/system/bin/render_service',
                 b'/system/lib64/libnative_image.so',
                 b'/system/lib64/chipset-sdk-sp/libsurface.z.so'):
        if not stat.S_ISREG(old[name][2]):
            raise ValueError(f'unexpected commercial file {name!r}')
    for name in (b'/system/bin', b'/system/etc/init'):
        if not stat.S_ISDIR(old[name][2]):
            raise ValueError(f'expected directory {name!r}')
    for name in (b'/system/bin/egl-probe', b'/system/lib64/libnative_window.so',
                 b'/system/lib64/libnative_buffer.so'):
        if name in old:
            raise ValueError(f'unexpected diagnostic or shadow library {name!r}')
    # Require the exact CPU driver from the desktop build. Never add or replace
    # EGL libraries here. In particular the test-only queue cannot be installed.
    for name in ('libEGL_impl.so', 'libGLESv2_impl.so', 'libgallium_dri.so'):
        pos, size, mode, n = old[b'/system/lib64/' + name.encode()]
        if n or not stat.S_ISREG(mode) or data[pos:pos+size] != (out/'egl-driver'/name).read_bytes():
            raise ValueError(f'desktop driver mismatch {name}')
    # Two records fit in one extra page. Disk block numbers remain untouched.
    buf = bytearray(end + 4096)
    buf.extend(data[end:])
    records = {k: (p+4096, s, mode, n) for k, (p, s, mode, n) in old.items()}
    additions = {BIN: (program, 0o100755), CFG: (config(), 0o100644)}
    for name, (body, mode) in additions.items():
        buf.extend(bytes(-len(buf) % 4096))
        records[name] = (len(buf), len(body), mode, 0)
        buf.extend(body)
    header.pack_into(buf, 0, b'FLROM002', len(records), epoch)
    for i, name in enumerate(sorted(records)):
        entry.pack_into(buf, header.size + i*entry.size, name, *records[name])
    check, _, stamp = read_index(buf)
    if (stamp != epoch or check.keys() - old.keys() != additions.keys() or
            buf[end+4096:len(data)+4096] != data[end:]):
        raise ValueError('original payload changed')
    for name, (p, s, mode, n) in old.items():
        if check[name] != (p+4096, s, mode, n):
            raise ValueError(f'original record changed {name!r}')
    for name, (body, mode) in additions.items():
        pos, size, m, n = check[name]
        if mode != m or n or buf[pos:pos+size] != body:
            raise ValueError(f'diagnostic record mismatch {name!r}')
    return buf


def prepare(source, wrapper=False):
    source = source.resolve(strict=True)
    tools = Path(os.environ.get('OH', '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native'))/'llvm/bin'
    # Always create a fresh directory. Existing OTA and desktop runs are inputs only.
    work = Path(tempfile.mkdtemp(prefix='egl-service-', dir=out))
    exe = work/'egl-window-diag'
    base = Path(__file__).resolve().parent
    libs = ['EGL', 'GLESv3'] if wrapper else ['EGL_impl', 'GLESv2_impl']
    cmd = [tools/'aarch64-unknown-linux-ohos-clang', '-Wall', '-Wextra', '-Werror',
           '-DFL_EGL_SERVICE', '-DWINDOW_TEST', base/'probe.c']
    if not wrapper:
        cmd += ['-L', out/'egl-driver']
    subprocess.run(cmd + ['-l'+name for name in libs] + ['-o', exe], check=True)
    elf = subprocess.check_output([tools/'llvm-readelf', '-hd', exe], text=True)
    deps = set(re.findall(r'NEEDED.*?\[(.*?)\]', elf))
    if not re.search(r'Machine:\s+AArch64', elf) or deps != {'libc.so', *('lib'+name+'.so' for name in libs)}:
        raise ValueError(f'unexpected probe ELF {deps}')
    binary = exe.read_bytes()
    if b'loop_open' in binary or b'OH_ConsumerSurface_Create' not in binary:
        raise ValueError('expected a real consumer probe')
    result = augment((source/'harmony.root').read_bytes(), binary)
    for name in ['harmony.ram'] + [f'pages{i}.img' for i in range(4)]:
        (work/name).symlink_to((source/name).resolve(strict=True))
    (work/'harmony.root').write_bytes(result)
    (work/'egl_window_diag.cfg').write_bytes(config())
    print('PASS isolated service profile, all original entries retained', sorted(deps))
    print('OTA_RUN=' + shlex.quote(str(work)) +
          ' python3 -B boot-tests/boot.py fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop')
    print('python3 -B egl-driver/service.py --check ' + shlex.quote(str(work/'fl-init.log')))
    return work


def verify(log):
    def find(pattern, text):
        found = re.search(pattern, text)
        if not found:
            raise ValueError('missing boot evidence ' + pattern)
        return found

    find(r'FL_LOADED pid=1 exe=/system/bin/init ', log)
    for name in ('samgr', 'allocator_host', 'render_service'):
        find(r'ServiceStart started info ' + name + r'\(pid \d+ uid \d+\)', log)
    find(r'HdfAllocatorDriverInit', log)
    ready = find(r'Handle set param msgId \d+ pid \d+ key: bootevent\.renderservice\.ready', log)
    start = find(r'ServiceStart started info egl_window_diag\(pid (\d+) uid 2000\)', log[ready.end():])
    pid = int(start[1])
    if pid <= 1 or log.count('ServiceStart started info egl_window_diag(') != 1:
        raise ValueError('expected one independent diagnostic process')
    find(rf'FL_LOADED pid={pid} exe=/system/bin/egl-window-diag ', log)
    marker = rf'FL_EGL_REAL pid={pid} '
    if re.search(marker + r'(EGL probe failed|unexpected probe identity)', log):
        raise ValueError('NativeWindow probe reported failure')
    for item in ('EGL probe starting', 'EGL_DEFAULT_DISPLAY GLES 3 softpipe',
                 'EGL window config ready', 'EGL NativeWindow current'):
        log = log[find(marker + item, log).end():]
    for frame in range(2):
        for item in (f'swap frame={frame}', f'submitted frame={frame}',
                     f'acquired frame={frame} width=17 height=13 stride=(\\d+) size=(\\d+) format=12',
                     f'verified frame={frame} pixels=221'):
            match = find(marker + item, log)
            if match.groups() and (int(match[1]) < 68 or int(match[2]) < int(match[1])*13):
                raise ValueError('invalid buffer dimensions')
            log = log[match.end():]
    for item in ('PASS NativeWindow two frames 442 RGBA pixels', r'PASS EGL 1\.\d softpipe 256 RGBA pixels'):
        log = log[find(marker + item, log).end():]
    find(rf'FL_EXIT pid={pid} code=0\b', log)
    print('PASS real NativeWindow queue and pixel readback, PID', pid)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=out/'egl-desktop-run')
    parser.add_argument('--wrapper', action='store_true', help='link through the commercial EGL and GLES wrappers')
    parser.add_argument('--check', type=Path)
    args = parser.parse_args()
    if args.check:
        verify(args.check.read_text(errors='replace'))
    else:
        prepare(args.source, args.wrapper)
