"""Opt-in software TEE for disposable QEMU installations only."""
from contextlib import contextmanager
from pathlib import Path
import os
import socket
import stat
import subprocess

from boot_watch import stop_process


def provision(root):
    # Never initialize over an existing installation or reissue a lost master.
    root.mkdir(mode=0o700)
    (root / 'volume').mkdir(mode=0o700)
    fd = os.open(root / 'test.master', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(os.urandom(32))
        f.flush()
        os.fsync(f.fileno())
    with _session(root, True):
        pass


@contextmanager
def _pair():
    child, guest = socket.socketpair()
    with child, guest:
        yield child, guest


def host(root):
    return _session(root, False)


@contextmanager
def _session(root, init, *, test_volume=False):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError('Expected private test directory')
    server = Path(__file__).resolve().parents[1] / 'out/tee-store-server'
    options = ['--init'] if init else []
    if test_volume:
        if init:
            raise ValueError('Use an initialized isolated test store')
        server = server.with_name('tee-volume-server')
    # Anonymous connected stream. No socket name or unauthenticated listener.
    with _pair() as (child, guest):
        fd = os.open(root / 'test.master', os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_size != 32 or info.st_nlink != 1 or
                    info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
                raise PermissionError('Invalid test master')
            proc = subprocess.Popen([server, root / 'volume', str(child.fileno()), str(fd)] + options,
                                    pass_fds=(child.fileno(), fd))
        finally:
            os.close(fd)
        child.close()
        try:
            guest.settimeout(5)
            if guest.recv(1) != b'\x01':
                raise RuntimeError('Failed to authenticate TEE test store')
            guest.settimeout(None)
            yield guest
        finally:
            # Disconnect first so the server can finish any in-flight commit.
            # A cleanup timeout must not mask the primary boot failure.
            guest.close()
            try:
                rc = proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                stop_process(proc)
                rc = None
        if rc is None:
            raise RuntimeError('TEE test server did not stop')
        if rc:
            raise RuntimeError('TEE test server failed')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--init', required=True, type=Path)
    provision(parser.parse_args().init)
