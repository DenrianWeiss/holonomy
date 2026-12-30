"""Isolate each RenderService lifetime on its own private vtest stream."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def stop(host):
    if host.poll() is None:
        host.terminate()
        try:
            host.wait(timeout=5)
        except subprocess.TimeoutExpired:
            host.kill()
            host.wait()


@contextmanager
def renderers(count):
    if not 1 <= count <= 3:
        raise ValueError('FL_VTEST_SESSIONS expects 1..3')
    with tempfile.TemporaryDirectory(prefix="fl-virgl-", dir="/private/tmp") as tmp, ExitStack() as stack:
        paths = []
        for i in range(count):
            sock = Path(tmp) / f'renderer{i}.sock'
            env = dict(os.environ)
            if os.getenv("FL_HOST_DISPLAY") == "1" and i == 0:
                env["FL_IO_CONTROL"] = str(Path(tmp)/"control.sock")
                # QEMU owns the interactive display. A second, non-interactive
                # NSPanel would obscure other apps and duplicate the desktop.
                if os.getenv("QEMU_WINDOW") == "1":
                    env["FL_IO_WINDOW"] = "0"
            else:
                env.pop("FL_IO_CONTROL",None)
            command = [ROOT/'gpu-driver/host-vtest.sh', sock]
            if os.getenv('FL_HOST_DISPLAY') == '1':
                command = [sys.executable, '-B', ROOT/'boot-tests/virgl_mux.py', sock]
            host = subprocess.Popen(command, cwd=ROOT, env=env)
            stack.callback(stop, host)
            for _ in range(500):
                if host.poll() is not None:
                    raise SystemExit("vtest renderer exited during startup")
                if sock.is_socket() and ("FL_IO_CONTROL" not in env or Path(env["FL_IO_CONTROL"]).is_socket()):
                    break
                time.sleep(.02)
            else:
                raise SystemExit("vtest socket was not created")
            paths.append(str(sock))
        yield paths


def main():
    image = Path(os.environ['ABI_IMAGE_DIR']).resolve()
    if not (image/'harmony.root').is_file():
        raise SystemExit("Expected an OHOS virpipe image in ABI_IMAGE_DIR")
    direct = os.getenv("FL_HOST_DISPLAY") == "1"
    if direct and (os.getenv("FL_VTEST_ZLIB") != "6" or os.getenv("VIRGL_ANGLE_BACKEND") != "metal" or
                   os.getenv("QEMU_MODE") != "1920x1080"):
        raise SystemExit("Host display needs Metal, sparse v6 and 1920x1080")
    with renderers(3 if direct else int(os.getenv('FL_VTEST_SESSIONS', '3'))) as paths:
        env = dict(os.environ, FL_VTEST_SOCKET=paths[0], ABI_IMAGE_DIR=str(image),
                   FL_VTEST_RESERVE=os.pathsep.join(paths[1:]))
        if direct:
            env["FL_DISPLAY_CONTROL"] = str(Path(paths[0]).parent/"control.sock")
        env.setdefault('FL_BYPASS_DEBUGLOG', 'false')
        env.setdefault('FL_VIRTIO_LOG', '1')
        return subprocess.call(['make','abi-commercial-tee-test'],cwd=ROOT,env=env)


if __name__ == '__main__':
    raise SystemExit(main())
