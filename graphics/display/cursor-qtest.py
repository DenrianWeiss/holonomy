"""Probe the QEMU 2D scanout cursor transfer path. CPU stopped, no guest image."""
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time


def test(qemu, temp, s, width, height):
    def io(cmd):
        qemu.stdin.write(cmd + '\n')
        qemu.stdin.flush()
        while True:
            line = qemu.stdout.readline()
            if not line.startswith("IRQ "):
                break
        assert line.startswith("OK"), (cmd, line)
        return int(line.split()[1], 16) if len(line.split()) > 1 else 0

    def write(addr, data):
        io(f'write {addr} {len(data)} 0x{data.hex()}')

    dev = next(d for d in range(0xa000000, 0xa004000, 512) if io(f'readl {d + 8}') == 16)
    ram = 0x40100000
    px = ram + 0x10000
    n = width * height * 4
    scratch = px + n + 0x10000
    for off, val in [(0x70, 3), (0x24, 1), (0x20, 1), (0x24, 0), (0x20, 0),
                     (0x70, 11), (0x30, 0), (0x38, 8), (0x80, ram), (0x90, ram+128),
                     (0xa0, ram+256), (0x44, 1), (0x70, 15)]:
        io(f'writel {dev + off} {val}')
    index = 0

    def submit(op, *args):
        nonlocal index
        cmd = struct.pack('<I20x' + 'I'*len(args), op, *args)
        write(ram+512, cmd)
        write(ram+1024, bytes(24))
        write(ram, struct.pack('<QIHHQIHH', ram+512, len(cmd), 1, 1, ram+1024, 24, 2, 0))
        index += 1
        write(ram+128, struct.pack('<HH16x', 1, index))
        io(f'writel {dev + 0x50} 0')
        end = time.monotonic() + 1
        while io(f'readw {ram + 258}') != index:
            assert time.monotonic() < end
        assert io(f'readl {ram+1024}') == 0x1100, op

    with s.makefile('rwb') as qmp:
        assert 'QMP' in json.loads(qmp.readline())
        def execute(cmd, **args):
            qmp.write(json.dumps(dict(execute=cmd, arguments=args)).encode()+b'\n')
            qmp.flush()
            assert 'return' in json.loads(qmp.readline())
        def check(x, y, color):
            path = temp / 'out.ppm'
            execute('screendump', filename=str(path))
            image = path.read_bytes().split(b'\n', 3)[-1]
            a = (y * width + x) * 3
            assert image[a:a+3] == color, image[a:a+3]

        execute('qmp_capabilities')
        submit(0x101, 1, 2, width, height)
        submit(0x106, 1, 2, px, 0, n, 0, scratch, 0, width*512*4, 0)
        submit(0x103, 0, 0, width, height, 0, 1)
        submit(0x105, 0, 0, 1, 1, n, 0, 1, 0)
        submit(0x105, 0, 0, width, height, 0, 0, 1, 0)
        submit(0x104, 0, 0, width, height, 1, 0)
        write(scratch, b'\0\0\xff\xff')
        write(scratch + width*4, b'\xff\0\0\xff')
        submit(0x105, 8, 9, 1, 2, n, 0, 1, 0)
        submit(0x104, 8, 9, 1, 2, 1, 0)
        check(8, 9, b'\xff\0\0')
        check(8, 10, b'\0\0\xff')
        assert io(f'readl {px + (9*width+8)*4}') == 0
        submit(0x105, 8, 9, 1, 2, (9*width+8)*4, 0, 1, 0)
        submit(0x104, 8, 9, 1, 2, 1, 0)
        check(8, 9, bytes(3))
        check(8, 10, bytes(3))


objects = subprocess.check_output(['qemu-system-aarch64', '-object', 'help'], text=True)
monitor = (['-object', 'monitor-qmp,id=cursor-monitor,chardev=qmp'] if 'monitor-qmp' in objects
           else ['-mon', 'chardev=qmp,mode=control'])
for width, height in ((1024, 600), (1920, 1080), (2560, 1440)):
    with tempfile.TemporaryDirectory() as folder:
        client, server = socket.socketpair()
        directory = Path(folder)
        with subprocess.Popen(['qemu-system-aarch64', '-machine', 'virt', '-cpu', 'max', '-m', '128M',
                               '-S', '-nodefaults', '-no-user-config', '-global', 'virtio-mmio.force-legacy=false',
                               '-device', 'virtio-gpu-device', '-display', 'none', '-qtest', 'stdio',
                               '-qtest-log', '/dev/null', '-chardev', f'socket,id=qmp,fd={server.fileno()}',
                               *monitor], pass_fds=(server.fileno(),),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
            try:
                server.close()
                client.settimeout(3)
                test(process, directory, client, width, height)
            finally:
                client.close()
                process.terminate()
print('PASS QEMU cursor backing offset, color, pitch, guest isolation and restore')
