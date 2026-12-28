"""Bounded serial monitoring shared by direct, QMP, and restart boots."""
from contextlib import contextmanager
from pathlib import Path
import re
import subprocess
import sys
import time


class BootFailure(RuntimeError):
    """A terminal guest observation. Never include unfiltered guest text."""


# These reject the requested ABI or algorithm. EINTR, EAGAIN, EBUSY,
# ENOMEM, ENOKEY and ordinary filesystem failures are not terminal evidence.
UNSUPPORTED = {-25, -38, -93, -95}
# key_control.c probes the v2 ADD_KEY ioctl with a NULL argument. Both
# EFAULT (supported) and ENOTTY (fallback) can precede a working provider.
KEY_PROBE = {-14, -25}
EL5 = re.compile(rb'FL_EL5_(IOCTL|REPLY|END|NO_PROVIDER) ((?:[a-z_]+=[a-z0-9-]+ ?)+)')
SERVICE = re.compile(rb'ServiceStart started info (?:foundation|installs|storage_manager|'
                     rb'storage_daemon|el5_filekey_manager)\(pid [0-9]+ ')


class InstallFailure:
    """Only the firstboot desktop goal requires a working EL5 install chain.

    Binder sequence numbers are local to a server. Join successive replies
    by their endpoint, never by assuming a global transaction ID. Require a
    matching transmitted END and actual delivery of the failed code 28.
    """
    def __init__(self):
        self.reset()

    def reset(self, previous=None):
        self.previous = previous
        self.source = self.manager = self.keys = self.job = self.completed = None
        self.probe = self.key_error = None
        self.no_provider = False
        self.policy = []

    def inspect(self, line):
        if b'ServiceStart started info ' in line and SERVICE.search(line):
            self.reset()
        if b'FL_EL5_' not in line:
            return
        for match in EL5.finditer(line):
            try:
                pairs = match[2].split()
                fields = dict(pair.split(b'=', 1) for pair in pairs)
                if len(fields) != len(pairs):
                    self.reset()
                    continue
                reason = self.event(match[1], fields)
            except (KeyError, ValueError):
                # A torn or interleaved trace cannot establish causality.
                self.reset()
                continue
            if reason:
                return reason

    def event(self, event, f):
        pid, seq = int(f[b'pid']), int(f[b'seq'])
        if event == b'NO_PROVIDER':
            if self.job == (pid, seq, 16) and not self.completed:
                self.no_provider = True
            return
        if event == b'IOCTL':
            if f[b'cmd'] == b'c0506617' and f[b'code'] == b'21':
                rc = int(f[b'rc'])
                if (seq and f[b'kind'] == b'4' and f.get(b'target') == b'root'
                        and rc in KEY_PROBE | UNSUPPORTED):
                    self.reset(self.previous if self.source is None else None)
                    self.source, self.probe = pid, rc
                else:
                    self.reset()
            elif (f[b'cmd'] == b'400cf554' and f[b'code'] == b'28' and f[b'kind'] == b'4'
                  and self.job == (pid, seq, 16)):
                if len(self.policy) >= 2:
                    self.reset()
                else:
                    self.policy.append(int(f[b'rc']))
            return
        if event == b'END':
            units = int(f[b'units'])
            if self.job != (pid, seq, units) or f[b'layout'] != b'str8' or f[b'sent'] != b'1':
                self.reset()
                return
            status, n, last = int(f[b'status']), int(f[b'policies']), int(f[b'last_rc'])
            if not units and not n and not last and status == 10030208:
                self.completed = pid, units, status, 'key generation unsupported'
            elif (units == 16 and self.policy in ([last], [0, last]) and n == len(self.policy)
                  and (last in UNSUPPORTED or (last == -126 and self.no_provider))
                  and status == 10030208 - last):
                reason = 'directory provider unavailable' if last == -126 else 'directory policy unsupported'
                self.completed = pid, units, status, reason
            else:
                self.reset()
            return

        sender, stage = int(f[b'from']), f[b'stage']
        code, status, units = f[b'code'], int(f[b'status']), int(f[b'units'])
        if f[b'delivery'] != b'0':
            self.reset()
            return
        if stage in (b'daemon', b'manager'):
            expected = 13600231 if self.probe in KEY_PROBE else 13600003
            if not (seq and status == expected and f[b'layout'] == b'status'
                    and units == -1 and f[b'bytes'] == b'4'):
                self.reset()
            elif stage == b'daemon' and sender == self.source and code == b'21':
                self.manager, self.key_error = pid, status
            elif (stage == b'manager' and sender == self.manager and code == b'31'
                  and status == self.key_error):
                self.keys = pid
            else:
                self.reset()
        elif stage in (b'app', b'group'):
            empty = not units and sender == self.keys and f[b'bytes'] == b'12'
            identifier = units == 16 and f[b'bytes'] == b'44'
            if (seq and status == 0 and f[b'layout'] == b'str16' and (empty or identifier)
                    and (stage, code) in ((b'app', b'3'), (b'group', b'7'))):
                if identifier:
                    self.reset()
                self.job = pid, seq, units
            else:
                self.reset()
        elif stage == b'install':
            done = self.completed
            if not (done and done[:3] == (sender, units, status) and code == b'28'
                    and f[b'layout'] == b'str8' and int(f[b'bytes']) == 12 + units):
                self.reset()
                return
            reason = done[3]
            if not units and self.key_error == 13600231:
                # Only compare sequence numbers from the same installs process.
                # A duplicated serial fragment is not a second failed request.
                route = (self.source, self.manager, self.keys, sender, pid)
                request = self.job[1]
                prior = self.previous
                self.reset((route, request))
                if not prior or prior[0] != route or prior[1] == request:
                    return
                reason = 'repeated app key generation failure (13600231)'
            return f'EL5 {reason}, failed install delivered (status={status})'


FATAL = (
    (b'KERN: fatal ', 'Zircon reported a fatal exception'),
    (b'FL_VOLUME_HUB failed line=', 'volume hub assertion'),
    (b'ZIRCON KERNEL PANIC', 'Zircon kernel panic'),
    (b'liblinux kernel panic', 'liblinux kernel panic'),
    (b'Kernel panic - not syncing:', 'guest kernel panic'),
    (b'Boot-test-failed!', 'userboot test failure'),
    (b'FL_TEE_STORE failed rc=', 'TEE store setup failed'),
)
BBOX_FATAL = re.compile(rb'FL_BBOX kind=fatal seq=\d+ ms=\d+ pid=(\d+) tid=\d+ stage=[0-9a-f]+ '
                        rb'type=[0-9a-f]+ ec=[0-9a-f]+ sig=(4|5|6|7|8|11|31) code=')
PID1 = re.compile(rb'FL_(?:STOP|EXIT|TERMINATE|SIGNAL_FATAL) pid=1\b|FL_CHILD status=-?[0-9]+')
EXIT_STATUS = re.compile(rb'userboot: \*\*\* Exit status (-?[1-9][0-9]*) \*\*\*')
EXEC_LINE = re.compile(rb'FL_EXEC (\S+) pid=(\d+)')
PROFILE_LINE = re.compile(rb'profile/([A-Za-z0-9_.-]+)\.json')
DOMAIN_LINE = re.compile(rb'FL_DOMAIN u:r:([A-Za-z0-9_]+):s0')
CRITICAL_SERVICE_TOKENS = (
    b'foundation', b'installs', b'installd', b'accountmgr', b'samgr', b'appspawn',
    b'render_service', b'render-service', b'composer', b'hilogd', b'sceneboard',
)


class SerialWatch:
    def __init__(self, log, *, init=False, firstboot=False, integrated=False, echo=None):
        self.log = Path(log)
        self.trace_capture = None
        self.init = init
        self.integrated = integrated
        self.install = InstallFailure() if init and firstboot else None
        self.echo = echo
        self.cursor = 0
        self.partial = b''
        self.panic = False
        self.abort_sites = {}
        self.frames = {}
        self.stopped_sites = {}
        self.line_no = 0
        self.exec_recent = []
        self.pid_info = {}
        self.nonfatal_bbox = []
        self.handover = False
        self.deferred_failure = None

    def fail(self, reason):
        raise BootFailure(f'{reason}. See {self.log}')

    def noncritical_pid(self, pid_bytes):
        pid = int(pid_bytes)
        if pid == 1:
            return False
        info = self.pid_info.get(pid)
        if not info:
            return False
        text = b' '.join(info).lower()
        return not any(tok in text for tok in CRITICAL_SERVICE_TOKENS)

    def track_identity(self, line):
        self.line_no += 1
        if match := EXEC_LINE.search(line):
            pid = int(match.group(2))
            exe = match.group(1)
            self.exec_recent.append((self.line_no, pid, exe))
            self.exec_recent = self.exec_recent[-64:]
            self.pid_info[pid] = (exe, b'', b'')
            return
        info_key = None
        if b'FL_ARGS ' in line:
            if match := PROFILE_LINE.search(line):
                for lno, pid, exe in reversed(self.exec_recent):
                    if self.line_no - lno <= 64 and exe.endswith(b'sa_main') and not self.pid_info.get(pid, (b'', b'', b''))[1]:
                        info_key = (pid, 1, match.group(1))
                        break
        elif b'FL_DOMAIN ' in line:
            if match := DOMAIN_LINE.search(line):
                for lno, pid, exe in reversed(self.exec_recent):
                    if self.line_no - lno <= 64 and not self.pid_info.get(pid, (b'', b'', b''))[2]:
                        info_key = (pid, 2, match.group(1))
                        break
        if info_key:
            pid, idx, val = info_key
            cur = list(self.pid_info[pid])
            cur[idx] = val
            self.pid_info[pid] = tuple(cur)

    def inspect(self, line, complete=True):
        for tag, reason in FATAL:
            if tag in line:
                self.fail(reason)
        if match := EXIT_STATUS.search(line):
            self.fail(f'userboot exit status {match[1].decode()}')
        if not self.init:
            if b'FL_ERROR ' in line:
                self.fail('guest test reported FL_ERROR')
            return
        self.track_identity(line)
        if self.integrated and (match := BBOX_FATAL.search(line)):
            if self.noncritical_pid(match.group(1)):
                self.nonfatal_bbox.append(line)
            else:
                reason = f'BBox fatal signal {match[2].decode()} in PID {match[1].decode()}'
                if not self.handover or int(match[1]) == 1:
                    self.fail(reason)
                if not self.deferred_failure:
                    self.deferred_failure = reason
                    print(f'{reason}. Interactive recovery in progress, test marked failed.', flush=True)
        if self.integrated and b'prelinker execution failed, ws =' in line:
            self.fail('prelinker terminated unsuccessfully')
        if self.integrated and b'DRIVER OOPS' in line:
            self.fail('integrated VirtIO driver failure')
        if b'FL_CORE_READ path=' in line:
            self.fail('required boot image read failed')
        if b'FL_ERROR virtgpu' in line:
            self.fail('virtgpu scanout failed')
        if self.integrated and self.install is not None and b'RollBack result when Boot Time Out is ' in line:
            self.fail('guest boot timeout rollback')
        if b'DoRebootPanic panic caused by panic:' in line:
            self.panic = True
        if self.panic and b'Shutdown time recorded:' in line:
            self.fail('guest panic shutdown')
        if complete and self.integrated and b'FL_ABORT_FRAME' in line:
            # Frame 03 is above libc abort and the service fault reporter.
            # A single exit may be recoverable. Do not count split lines,
            # duplicate traces or different libraries as a restart loop.
            match = re.search(rb'FL_ABORT_FRAME pid=(\d+) tid=\d+ #03 pc ([0-9a-f]+) '
                              rb'([\w.+-]+\.so)\b', line)
            if match:
                pid, pc, module = match.groups()
                if not self.noncritical_pid(pid) and module not in (b'ld-musl-aarch64.so', b'libc.so'):
                    prior = self.abort_sites.setdefault((module, pc), pid)
                    if prior != pid:
                        self.fail(f'repeated service abort in {module.decode()} at {pc.decode()}')
        if complete and self.integrated and b'FL_TRACE pid=' in line:
            match = re.search(rb'FL_TRACE pid=(\d+) #02 pc ([0-9a-f]+) ([\w.+-]+\.so)\b', line)
            if match:
                pid, pc, module = match.groups()
                if len(self.frames) >= 256:
                    self.frames.pop(next(iter(self.frames)))
                self.frames[pid] = module, pc
        if complete and self.integrated and b'FL_STOP pid=' in line:
            match = re.search(rb'FL_STOP pid=(\d+) reason=(\d+)\b', line)
            if match:
                pid, reason = match.groups()
                site = self.frames.pop(pid, None)
                if not self.noncritical_pid(pid) and site and reason == b'1' and site[0] not in (b'ld-musl-aarch64.so', b'libc.so'):
                    if self.stopped_sites.setdefault(site, pid) != pid:
                        self.fail(f'repeated service crash in {site[0].decode()} at {site[1].decode()}')
                    if len(self.stopped_sites) > 256:
                        self.stopped_sites.pop(next(iter(self.stopped_sites)))
        if complete and PID1.search(line):
            self.fail('PID 1 stopped or exited')
        if complete and self.install:
            if reason := self.install.inspect(line):
                self.fail(reason)

    def feed(self, data, final=False):
        # Bound unterminated lines, retaining enough overlap for split tags.
        lines = (self.partial + data).split(b'\n')
        self.partial = lines.pop()
        for line in lines:
            self.inspect(line)
        if self.partial:
            self.inspect(self.partial, complete=final)
            self.partial = self.partial[-4096:]

    def read(self, final=False):
        if self.trace_capture is not None:
            self.trace_capture.drain(final)
        with self.log.open('rb') as serial:
            serial.seek(self.cursor)
            while True:
                block = serial.read(256 * 1024)
                if self.echo and block:
                    self.echo.write(block)
                    self.echo.flush()
                self.cursor += len(block)
                self.feed(block, final=final and not block)
                if not final or not block:
                    return block

    def wait(self, proc, timeout):
        deadline = None if timeout is None else time.monotonic() + timeout
        while proc.poll() is None:
            data = self.read()
            if deadline is not None and time.monotonic() >= deadline:
                self.fail('QEMU timeout')
            if data:
                continue
            try:
                proc.wait(timeout=0.05)
            except subprocess.TimeoutExpired:
                pass
        self.read(final=True)
        if self.deferred_failure:
            self.fail(self.deferred_failure)
        if proc.returncode:
            self.fail(f'QEMU exited with status {proc.returncode}')


def stop_process(proc, grace=2):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


@contextmanager
def managed_process(command, **kwargs):
    with subprocess.Popen(command, **kwargs) as proc:
        try:
            yield proc
        finally:
            stop_process(proc)


def run_serial(command, *, cwd, log, timeout, init=False, live=False, pass_fds=()):
    watch = SerialWatch(log, init=init, echo=sys.stdout.buffer if live else None)
    with Path(log).open('wb') as out, managed_process(
            command, cwd=cwd, stdout=out, stderr=subprocess.STDOUT, pass_fds=pass_fds) as proc:
        watch.wait(proc, timeout)
