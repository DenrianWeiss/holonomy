"""Compare QEMU scanout against pixels submitted by the isolated test binary."""
import json
import os
import re
import select
import subprocess
import time
import sys
from pathlib import Path

from boot_watch import BootFailure, SerialWatch, managed_process


class ScanoutPower:
    """Wait for a continuous off interval, including polls with no serial output."""
    grace = 30.0
    marker = re.compile(rb'FL_SCANOUT_STATE enabled=([01]) resource=([0-9]+) ')

    def __init__(self):
        self.since = None
        self.partial = b''

    def expired(self, data, now):
        stream = self.partial + data
        consumed = 0
        for event in self.marker.finditer(stream):
            consumed = event.end()
            enabled, resource = event.groups()
            if enabled == b'1' and resource != b'0':
                self.since = None
            elif enabled == b'0' and resource == b'0' and self.since is None:
                self.since = now
        self.partial = stream[max(consumed, len(stream) - 64):]
        return self.since is not None and now - self.since >= self.grace


class QMP:
    """Keep draining serial even when a QMP message is delayed or incomplete."""
    def __init__(self, vm, watch, poll, events=None):
        self.vm, self.watch, self.poll = vm, watch, poll
        self.events = events
        self.shutdown_reason = None
        self.buffer = bytearray()
        self.sequence = 0

    def record(self, msg):
        if msg.get('event') == 'SHUTDOWN':
            self.shutdown_reason = (msg.get('data') or {}).get('reason')
        if self.events is not None:
            with self.events.open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(msg, separators=(',', ':')) + '\n')

    def drain_events(self):
        while True:
            while b'\n' in self.buffer:
                line, _, rest = self.buffer.partition(b'\n')
                try:
                    msg = json.loads(line)
                except ValueError:
                    break
                self.buffer = bytearray(rest)
                if isinstance(msg, dict):
                    self.record(msg)
            if not select.select([self.vm.stdout], [], [], 0)[0]:
                return
            data = os.read(self.vm.stdout.fileno(), 65536)
            if not data:
                return
            self.buffer.extend(data)

    def receive(self, deadline, monitor=True):
        while b'\n' not in self.buffer:
            if monitor:
                self.poll()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.watch.fail('QMP timeout')
            if not select.select([self.vm.stdout], [], [], min(remaining, .05))[0]:
                continue
            data = os.read(self.vm.stdout.fileno(), 65536)
            if not data:
                if monitor:
                    self.watch.read(final=True)
                self.watch.fail('QMP connection closed')
            self.buffer.extend(data)
        line, _, self.buffer = self.buffer.partition(b'\n')
        msg = json.loads(line)
        if isinstance(msg, dict) and 'event' in msg:
            self.record(msg)
        return msg

    def send(self, name, /, *, monitor=True, **args):
        self.sequence += 1
        self.vm.stdin.write((json.dumps(dict(execute=name, arguments=args, id=self.sequence)) + '\n').encode())
        deadline = time.monotonic() + (10 if monitor else 1)
        while True:
            msg = self.receive(deadline, monitor)
            # Serial failure can interrupt the previous QMP command. Its late
            # reply must not complete the emergency screenshot request.
            if 'event' in msg or msg.get('id') != self.sequence:
                continue
            if 'error' in msg:
                self.watch.fail(f'QMP {name} failed')
            return


def vm_environment(command, out):
    # Only the interactive macOS VM needs an activity when its window
    # is obscured. Do not change user defaults or the renderer environment.
    if (sys.platform != 'darwin' or 'cocoa' not in command or
            os.environ.get('FL_VM_ACTIVITY', '1') == '0'):
        return None
    source = Path(__file__).with_name('qemu-activity.m')
    library = (out / 'qemu-activity.dylib').resolve()
    subprocess.run(['xcrun', 'clang', '-dynamiclib', '-fobjc-arc', '-framework',
                    'Foundation', str(source), '-o', str(library)], check=True)
    env = os.environ.copy()
    key = 'DYLD_INSERT_LIBRARIES'
    env[key] = os.pathsep.join(filter(None, [str(library), env.get(key)]))
    return env


def check(command, out, name, at=18, pass_fds=(), firstboot=False, integrated=False, size_px=(1024, 600)):
    commercial = name == 'fl-init'
    unplugged = os.getenv('FL_VNET_LINK_DOWN') == '1'
    if unplugged:
        if not (commercial and firstboot and integrated and os.getenv('FL_VNET') == 'nat'
                and 'unix:interactive.sock,server=on,wait=off' in command):
            raise ValueError('FL_VNET_LINK_DOWN requires interactive NAT firstboot')
        command = [*command, '-S']  # Set carrier before the first guest instruction.
    target = out / ('console.ppm' if commercial else 'scanout.ppm')
    marker = f'FL_CHECK t={at} pid=1 '.encode() if commercial else b'FL_STUB_OK scanout'
    # Launcher clock is independent of service sampling. A capture alone
    # cannot establish PID 1 or service liveness.
    clock_marker = f'FL_CAPTURE t={at} remaining=6'.encode()
    log = out / (name + '.log')
    log.write_bytes(b'')
    watch = SerialWatch(log, init=commercial, firstboot=firstboot, integrated=integrated)
    if 'file,id=fltrace,path=virtio.log' in command:
        from trace_capture import TraceCapture
        watch.trace_capture = TraceCapture(log)
    snapshots = {t: f'FL_CHECK t={t} pid=1 '.encode() for t in range(120, at, 120)} if commercial else {}
    # Preserve the last visible output near the guest launcher deadline,
    # including runs which roll back before the normal final capture.
    if commercial and firstboot and integrated:
        for second in (270, 288, 300, 312, 318, 330, 348, 372, 390, 420, 450, 510, 540, 570):
            if second < at:
                snapshots[second] = f'FL_CHECK t={second} pid=1 '.encode()
    # EGL observes before enqueue. Allow the compositor to present the frame
    # and keep the periodic snapshots as independent liveness evidence.
    visible_at = None
    pending = []
    tail = b''
    ready = False
    inactive = False
    power = ScanoutPower()
    # Keep a sleeping guest available for manual setup or QMP touch recovery.
    watch.handover = os.getenv('FL_HANDOVER') == '1'

    def poll():
        nonlocal tail, ready, visible_at, inactive
        data = watch.read()
        chunk = tail + data
        # The VirtIO worker logs only after SET_SCANOUT completed. A black
        # image is valid content and cannot establish that scanout stopped.
        if commercial and firstboot and integrated and power.expired(data, time.monotonic()):
            inactive = True
            watch.fail(f"Display output is not active (VirtIO scanout disabled for {power.grace:g}s)")
        if commercial and integrated and firstboot and visible_at is None and re.search(
                rb'FL_EGL_WINDOW pid=\d+ ms=\d+ content n=\d+ tid=\d+ colors=\d+ visible=[1-9]', chunk):
            visible_at = time.monotonic() + .5
        if visible_at is not None and time.monotonic() >= visible_at:
            pending.append('first-color')
            visible_at = float('inf')
        for second, tag in list(snapshots.items()):
            if tag in chunk:
                pending.append(second)
                del snapshots[second]
        if marker in chunk or (commercial and clock_marker in chunk):
            ready = True
        tail = chunk[-128:]

    with open(out / 'qemu-stderr.log', 'wb') as stderr_file, \
            managed_process(command, cwd=out, env=vm_environment(command, out), pass_fds=pass_fds, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=stderr_file, bufsize=0) as vm:
        (out / 'qemu.pid').write_text(str(vm.pid) + '\n', encoding='ascii')
        qmp = QMP(vm, watch, poll, out / 'qmp-events.jsonl')
        try:
            if 'QMP' not in qmp.receive(time.monotonic() + 10):
                watch.fail('Invalid QMP greeting')
            qmp.send('qmp_capabilities')
            if unplugged:
                qmp.send('set_link', name='flnet', up=False)
                qmp.send('cont')
                print('QEMU NAT cable disconnected until manual link-up', flush=True)
            deadline = time.monotonic() + max(120, at * 4)
            while True:
                poll()
                qmp.drain_events()
                while pending:
                    second = pending.pop(0)
                    qmp.send('screendump', filename=str(out / f'console-{second}.png'), format='png')
                if vm.poll() is not None:
                    qmp.drain_events()
                    watch.read(final=True)
                    detail = f' (qmp reason={qmp.shutdown_reason})' if qmp.shutdown_reason else ''
                    watch.fail(f'QEMU exited before capture (status={vm.returncode}{detail})')
                if ready:
                    break
                if time.monotonic() >= deadline:
                    watch.fail('No scanout marker before deadline')
                time.sleep(.05)
            time.sleep(.25)
            poll()
            qmp.send('screendump', filename=str(target))
            magic, size, depth, data = target.read_bytes().split(b'\n', 3)
            w, h = size_px
            if (magic, size, depth) != (b'P6', b'%d %d' % size_px, b'255') or len(data) != w * h * 3:
                watch.fail('Invalid scanout image')
            if commercial:
                if not any(data[36 * w * 3:]):
                    watch.fail('Empty commercial scanout')
                qmp.send('screendump', filename=str(out / 'console.png'), format='png')
            else:
                for y in range(600):
                    row = b''.join(bytes([x, y // 3, 90]) * 4 for x in range(256))
                    if data[y * 3072:(y + 1) * 3072] != row:
                        watch.fail(f'Scanout pixel mismatch in row {y}')
            watch.wait(vm, 320 if commercial else 150)
            print('PASS console scanout' if commercial else 'PASS all 614400 pixels in QEMU scanout')
        except BootFailure as error:
            (out / 'boot-failure.txt').write_text(str(error) + '\n', encoding='utf-8')
            if (watch.panic or inactive) and vm.poll() is None:
                try:
                    qmp.send('screendump', filename=str(out / ('console-inactive.png' if inactive else 'panic-shutdown.png')),
                             format='png', monitor=False)
                except (OSError, ValueError, BootFailure):
                    pass  # Never mask the original failure with a secondary QMP failure.
            raise
        except (OSError, ValueError) as error:
            watch.fail(f'Scanout failed ({type(error).__name__})')
