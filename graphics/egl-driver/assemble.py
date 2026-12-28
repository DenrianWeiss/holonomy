"""Build a private FLROM002 overlay and ZBI for a single PID 1 software GL test."""
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import time

out = Path(__file__).resolve().parents[1] / 'out'
run = out / 'egl-run'
header = struct.Struct('<8sQQ')
entry = struct.Struct('<512sQQII')
init = b'/system/bin/init'
probe = b'/system/bin/egl-probe'


def read_index(data):
    magic, n, epoch = header.unpack_from(data)
    end = header.size + n * entry.size
    if magic != b'FLROM002' or not 0 < n <= 131072 or end > len(data):
        raise ValueError('bad index')
    entries = {}
    last = b''
    for p in range(header.size, end, entry.size):
        raw, pos, size, mode, ranges = entry.unpack_from(data, p)
        name = raw.rstrip(b'\0')
        length = 12 * (ranges - 1) if ranges else size
        if (not name.startswith(b'/') or name <= last or len(name) >= 512 or b'\0' in name
                or pos < end or pos + length > len(data)):
            raise ValueError(f'bad entry {name!r}')
        last = name
        entries[name] = (pos, size, mode, ranges)
    return entries, end, epoch


def overlay(data, driver, desktop=False):
    entries, end, epoch = read_index(data)
    if not stat.S_ISREG(entries[init][2]):
        raise ValueError('expected regular system init')
    files = {}
    names = ['libEGL_impl.so', 'libGLESv2_impl.so', 'libgallium_dri.so']
    if desktop:
        names += ['libGLESv1_impl.so', 'libGLESv3_impl.so']
    else:
        # Only the isolated probe replaces the second-stage init.
        files = {init: (probe, 0o120777), probe: ((driver/'probe').read_bytes(), 0o100755)}
        if os.environ.get('EGL_TEST') == 'loopback':
            names.append('libnative_window.so')
            files[b'/system/lib64/libnative_buffer.so'] = (b'libnative_window.so', 0o120777)
    for name in names:
        files[b'/system/lib64/' + name.encode()] = ((driver/name).read_bytes(), 0o100644)
    if entries.keys() & files.keys() != (set() if desktop else {init}):
        raise ValueError('driver or probe path already exists')
    # Preserve the page alignment of the existing inline payload and extents.
    shift = (len(files.keys() - entries.keys()) * entry.size + 4095) & ~4095
    buf = bytearray(end + shift)
    buf.extend(data[end:])
    records = {key: (pos + shift, size, mode, n) for key, (pos, size, mode, n) in entries.items()}
    for key, (body, mode) in files.items():
        buf.extend(bytes(-len(buf) % 4096))
        records[key] = (len(buf), len(body), mode, 0)
        buf.extend(body)
    header.pack_into(buf, 0, b'FLROM002', len(records), epoch)
    for i, key in enumerate(sorted(records)):
        entry.pack_into(buf, header.size + entry.size * i, key, *records[key])
    checked, _, _ = read_index(buf)
    if checked != records or buf[end+shift:len(data)+shift] != data[end:]:
        raise ValueError('overlay verification failed')
    for key, (body, _) in files.items():
        pos, size, _, _ = checked[key]
        if buf[pos:pos+size] != body:
            raise ValueError(f'wrong inline content {key!r}')
    if desktop:
        for path, (pos, size, mode, ranges) in entries.items():
            if checked[path] != (pos + shift, size, mode, ranges):
                raise ValueError(f'original entry changed {path!r}')
    print('PASS desktop overlay' if desktop else 'PASS isolated overlay', len(records), 'entries, unchanged original payload')
    return buf


def assemble(desktop=False, integrated=None):
    if integrated and not desktop:
        raise ValueError('integrated launch requires the commercial desktop profile')
    folder = out/(integrated + '-run') if integrated else out/'egl-desktop-run' if desktop else run
    source = Path(os.environ.get('OTA_RUN', out/'redownload/run')).resolve(strict=True)
    if folder.is_symlink() or folder.resolve() == source:
        raise ValueError('independent output directory required')
    sdk = Path(os.environ.get('OH', '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native'))
    driver = out/'egl-window-driver' if not desktop and os.environ.get('EGL_TEST') in ('window', 'loopback') else out/'egl-driver'
    subprocess.run(['python3', '-B', Path(__file__).with_name('check.py'), sdk/'llvm/bin', driver], check=True)
    image = overlay((source/'harmony.root').read_bytes(), driver, desktop)
    folder.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp)
        for name in ['harmony.ram'] + [f'pages{i}.img' for i in range(4)]:
            (work/name).symlink_to((source/name).resolve(strict=True))
        (work/'harmony.root').write_bytes(image)
        if desktop:
            for file in work.iterdir():
                file.replace(folder/file.name)
            return
        (work/'rtc.bin').write_bytes(struct.pack('<Q', int(time.time())))
        subprocess.run([out/'sdk/tools/x64/zbi', '-o', 'egl.zbi', out/'fuchsia.zbi',
                        '-e', f'bin/fl-init={out}/fl-init', '-e', 'data/harmony.root=harmony.root',
                        '-e', 'data/harmony.ram=harmony.ram', '-e', 'data/rtc.bin=rtc.bin',
                        '-T', 'CMDLINE', '-e', 'userboot.test.next=bin/fl-init kernel.bypass-debuglog=true'],
                       cwd=work, check=True)
        for file in work.iterdir():
            file.replace(folder/file.name)
    if not desktop:
        print('PASS assembled', folder/'egl.zbi')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--desktop", action="store_true")
    parser.add_argument("--integrated", choices=("integrated", "integrated-smoke", "sign-live", "sign-firstboot", "usb-check"))
    args = parser.parse_args()
    assemble(args.desktop, args.integrated)
