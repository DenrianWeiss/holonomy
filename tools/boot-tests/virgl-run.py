"""Isolate each RenderService lifetime on its own private vtest stream."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import subprocess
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
            host = subprocess.Popen([ROOT/'gpu-driver/host-vtest.sh', sock], cwd=ROOT)
            stack.callback(stop, host)
            for _ in range(500):
                if host.poll() is not None:
                    raise SystemExit("vtest renderer exited during startup")
                if sock.is_socket():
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
    with renderers(int(os.getenv('FL_VTEST_SESSIONS', '3'))) as paths:
        env = dict(os.environ, FL_VTEST_SOCKET=paths[0], ABI_IMAGE_DIR=str(image),
                   FL_VTEST_RESERVE=os.pathsep.join(paths[1:]))
        env.setdefault('FL_BYPASS_DEBUGLOG', 'false')
        env.setdefault('FL_VIRTIO_LOG', '1')
        return subprocess.call(['make','abi-commercial-tee-test'],cwd=ROOT,env=env)


if __name__ == '__main__':
    raise SystemExit(main())
