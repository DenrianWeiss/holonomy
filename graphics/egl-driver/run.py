"""Launch the isolated EGL probe with read-only OTA disks and no network."""
import argparse
import os
import sys
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
from assemble import assemble, out, run


def verify(log):
    checks = [r'FL_EXEC /bin/init pid=1\b', r'FL_LOADED pid=1 exe=/system/bin/egl-probe ',
              r'EGL probe starting', r'PASS EGL 1\.\d+ softpipe 256 RGBA pixels',
              r'FL_EXIT pid=1 code=0\b', r'FL_CHILD status=0\b', r'Boot-test-successful!']
    if any(item in log for item in ('FL_ERROR', 'FL_STOP', 'EGL probe failed', 'FL_WINDOW')):
        raise ValueError('guest failure or timeout')
    for pattern in checks:
        match = re.search(pattern, log)
        if not match:
            raise ValueError('missing evidence ' + pattern)
        log = log[match.end():]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    assemble()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'boot-tests'))
    from accelerator import backend
    accel, cpu = backend()
    cmd = ['qemu-system-aarch64', '-M', 'virt,gic-version=3', '-accel', accel,
           '-cpu', cpu, '-m', '7168', '-smp', '4',
           '-nographic', '-monitor', 'none', '-nic', 'none', '-global', 'virtio-mmio.force-legacy=false']
    for i in range(4):
        cmd.extend(['-drive', f'file=pages{i}.img,format=raw,if=none,id=pages{i},readonly=on',
                    '-device', f'virtio-blk-device,drive=pages{i}'])
    cmd.extend(['-kernel', str(out/'shim.bin'), '-initrd', 'egl.zbi', '-no-reboot'])
    print('cd', shlex.quote(str(run)), '&&', shlex.join(cmd), flush=True)
    if args.dry_run:
        return
    log = run/'egl.log'
    with tempfile.NamedTemporaryFile(dir=run, delete=False) as stream:
        try:
            subprocess.run(cmd, cwd=run, stdout=stream, stderr=subprocess.STDOUT, check=True,
                           timeout=160 if accel != 'tcg' else 600)
        finally:
            os.replace(stream.name, log)
    verify(log.read_text(errors='replace'))
    print('PASS commercial loader, Mesa softpipe, 256 RGBA pixels and clean guest exit')


if __name__ == '__main__':
    main()
