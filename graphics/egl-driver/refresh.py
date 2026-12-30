"""Rebuild only the OHOS window bridge and derive a private software-GL index."""
import argparse
from hashlib import sha256
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

from binding import install_binding
from native_image import install_images, units
from raster import install_raster, units as raster_units
from assemble import entry, header, out, read_index

here = Path(__file__).resolve().parent
libraries = ('libEGL_impl.so', 'libGLESv1_impl.so', 'libGLESv2_impl.so',
             'libGLESv3_impl.so', 'libgallium_dri.so')


def rebuild(work, *, interactive=False):
    # Use exactly the cross compiler flags and link inputs of build.sh.
    # Nothing outside this temporary directory receives compiler output.
    build = work/'egl-mesa'
    src = work/'egl-src'
    driver = work/'driver'
    for dest, path in [(build, 'egl-mesa'), (src, 'egl-src'), (driver, 'egl-driver')]:
        shutil.copytree(out/path, dest, symlinks=True)
    shutil.copyfile(here/'oh_window.h', src/'src/egl/drivers/dri2/oh_window.h')
    install_binding(src)
    install_images(src)
    if not interactive:
        install_raster(src)
    lib = 'src/egl/libEGL_impl.so'
    commands = subprocess.check_output(['ninja', '-C', out/'egl-mesa', '-t', 'commands', lib],
                                       text=True).splitlines()
    link_cmd, = (shlex.split(c) for c in commands if ' -o ' + lib + ' ' in c)
    tools = Path(link_cmd[0]).parent
    if link_cmd[link_cmd.index('-o') + 1] != lib:
        raise ValueError('unexpected cross link layout')
    gallium = 'src/gallium/targets/dri/libgallium_dri.so'
    recipes = subprocess.check_output(['ninja', '-C', out/'egl-mesa', '-t', 'commands', gallium],
                                      text=True).splitlines()
    for unit in dict.fromkeys(units + raster_units):
        path = '../egl-src/src/gallium/' + unit
        command, = (shlex.split(c) for c in recipes if c.endswith(' -c ' + path))
        subprocess.run(command, cwd=build, check=True)
    # The configured Mesa build links thin archives referring to these objects.
    for name in ('frontends/dri/libdri.a', 'winsys/sw/dri/libswdri.a'):
        with (build/'src/gallium'/name).open('rb') as archive:
            if archive.read(8) != b'!<thin>\n':
                raise ValueError('expected a thin Mesa archive')
    link, = (shlex.split(c) for c in recipes if ' -o ' + gallium + ' ' in c)
    subprocess.run([arg for arg in link if not arg.startswith('-Wl,-rpath,')], cwd=build, check=True)
    subprocess.run([tools/'llvm-strip', '--strip-debug', '-o', driver/libraries[4], build/gallium],
                   check=True)
    for unit in ['platform_surfaceless.c', 'egl_dri2.c']:
        path = '../egl-src/src/egl/drivers/dri2/' + unit
        compile_cmd, = (shlex.split(c) for c in commands if c.endswith(path))
        if (compile_cmd[-2:] != ['-c', path] or
                not compile_cmd[compile_cmd.index('-o') + 1].startswith(lib + '.p/')):
            raise ValueError('unexpected cross build layout')
        subprocess.run(compile_cmd + ['-DFL_EGL_BOOT_TRACE=1'], cwd=build, check=True)
    # Meson normally removes its private build RPATH at install time.
    subprocess.run([arg for arg in link_cmd if not arg.startswith('-Wl,-rpath,')],
                   cwd=build, check=True)
    subprocess.run([tools/'llvm-strip', '--strip-debug', '-o', driver/libraries[0], build/lib],
                   check=True)
    subprocess.run(['python3', '-B', here/'check.py', tools, driver], check=True)
    return driver


def refresh(data, driver, *, linear_panel=None):
    records, _, _ = read_index(data)
    result = bytearray(data)
    index = {name: i for i, name in enumerate(records)}
    expected = dict(records)
    for library in libraries:
        name = b'/system/lib64/' + library.encode()
        pos, size, mode, ranges = records[name]
        original = data[pos:pos+size]
        base = (out/'egl-driver'/library).read_bytes()
        if (ranges or mode != 0o100644 or
                (original != base and
                 (library not in ('libEGL_impl.so', 'libgallium_dri.so') or
                  original[:20] != base[:20] or library.encode() + b'\0' not in original))):
            raise ValueError(f'expected an existing local Mesa library at {name!r}')
        payload = (driver/library).read_bytes()
        if payload == data[pos:pos+size]:
            continue
        result.extend(bytes(-len(result) % 4096))
        expected[name] = (len(result), len(payload), mode, 0)
        entry.pack_into(result, header.size + index[name]*entry.size, name, *expected[name])
        result.extend(payload)
        print(library, len(payload), sha256(payload).hexdigest())
    if linear_panel is not None:
        # Our virtual scanout accepts one precomposed RGBA plane. Request
        # client composition before the DPU receives a non-linear cmdlist.
        import sys
        sys.path.insert(0, str(here.parent/'update-loader'))
        from index_io import chunks
        name = b'/system/etc/param/graphic.para'
        pos, size, mode, ranges = records[name]
        original = b''.join(chunks(linear_panel, data, pos, size, ranges))
        key = b'persist.rosen.hardwarecomposer.enabled'
        if any(line.split(b'=',1)[0].strip() == key for line in original.splitlines()):
            raise ValueError('Explicit hardware composer setting already present')
        payload = original.rstrip(b'\n') + b'\n' + key + b'=0\n'
        result.extend(bytes(-len(result) % 4096))
        expected[name] = (len(result), len(payload), mode, 0)
        entry.pack_into(result, header.size + index[name]*entry.size, name, *expected[name])
        result.extend(payload)
    actual, end, _ = read_index(result)
    if actual != expected or data[end:] != result[end:len(data)]:
        raise ValueError('unexpected changes to the original index or payload')
    for library in libraries:
        pos, size, _, _ = actual[b'/system/lib64/' + library.encode()]
        if result[pos:pos+size] != (driver/library).read_bytes():
            raise ValueError(f'wrong inline payload for {library}')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('target', type=Path)
    parser.add_argument('--driver', type=Path,
                        help='use an independently built OHOS driver directory')
    parser.add_argument('--interactive', action='store_true',
                        help='omit diagnostic per-fragment and texture counters')
    parser.add_argument('--linear-panel', action='store_true',
                        help='request single-plane composition for the virtual display')
    args = parser.parse_args()
    if args.target.exists() or args.target.is_symlink():
        parser.error('choose a new output directory')
    with tempfile.TemporaryDirectory(dir=args.target.parent) as tmp:
        work = Path(tmp).resolve()
        driver = args.driver or rebuild(work, interactive=args.interactive)
        if args.driver:
            import os
            sdk = Path(os.environ.get('OH', '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native'))
            subprocess.run(['python3', '-B', here/'check.py', sdk/'llvm/bin', driver], check=True)
        data = refresh((args.source/'harmony.root').read_bytes(), driver,
                       linear_panel=args.source if args.linear_panel else None)
        run = work/'run'
        run.mkdir()
        (run/'harmony.root').write_bytes(data)
        for name in ['harmony.ram'] + [f'pages{i}.img' for i in range(4)]:
            (run/name).symlink_to((args.source/name).resolve(strict=True))
        run.rename(args.target)
        print('PASS', args.target, sha256(data).hexdigest())


if __name__ == '__main__':
    main()
