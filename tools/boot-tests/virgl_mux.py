"""Private vtest stream router. Each OPEN starts a fresh renderer process."""
import asyncio
import contextlib
import os
import mmap
import tempfile
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
HEADER = struct.Struct('<II')
OPEN, CREDIT, CHUNK, WINDOW = 0xffffffff, 1 << 31, 65536, 524288
LIMIT = 24


class Display:
    """Port 7 stays connected to QEMU while individual vtest workers exit."""
    REQUEST = struct.Struct('<IIII')
    HINTS = struct.Struct('<6I')  # IO_KEYS in host-iosurface.m
    ZERO = bytes(4)

    def __init__(self, path):
        self.path = path
        self.slots = [None]*LIMIT
        self.visible = None
        self.writer = None
        self.file = tempfile.TemporaryFile(dir=path.parent)
        self.file.truncate(4 + LIMIT*self.HINTS.size)
        self.table = mmap.mmap(self.file.fileno(), 0)

    def attach(self, client, env, control):
        index = self.slots.index(None)
        self.slots[index] = client
        self.HINTS.pack_into(self.table, 4 + index*self.HINTS.size, *([0]*6))
        fd = self.file.fileno()
        env.update(FL_IO_TOKEN_FD=str(fd), FL_IO_TOKEN_INDEX=str(index),
                   FL_IO_CONTROL=str(control))
        return (fd,)

    def detach(self, client):
        if self.visible is client:
            self.visible = None
        self.slots[self.slots.index(client)] = None

    async def forward(self, request):
        lo, hi, generation, length = self.REQUEST.unpack(request)
        token = lo if length else generation
        if not token:
            if not (lo or hi or generation or length) and self.visible:
                await self.visible.exchange(request, 0, 0)
                self.visible = None
            return self.ZERO
        if length and (hi or length > CHUNK):
            return self.ZERO
        # A hint only narrows the search. The worker must verify the token,
        # KOID and requested range under its own IOSurface lock.
        for index, client in enumerate(self.slots):
            if client is None or client.closing.is_set():
                continue
            if token not in self.HINTS.unpack_from(self.table, 4 + index*self.HINTS.size):
                continue
            reply = await client.exchange(request, generation, length)
            if not length and reply != self.ZERO:
                if self.visible and self.visible is not client:
                    await self.visible.exchange(bytes(16), 0, 0)
                self.visible = None if client.closing.is_set() else client
            return reply
        return self.ZERO

    async def connect(self, reader, writer):
        if self.writer:
            writer.close()
            return
        self.writer = writer
        try:
            while True:
                request = await reader.readexactly(16)
                writer.write(await self.forward(request))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.writer = None
            writer.close()

    def close(self):
        if self.writer:
            self.writer.close()
        self.table.close()
        self.file.close()


class Renderer:
    def __init__(self, router, sid):
        self.router = router
        self.sid = sid
        self.queue = asyncio.Queue()
        self.pending = self.used = 0
        self.resume = asyncio.Event()
        self.closing = asyncio.Event()
        self.control = None
        self.task = asyncio.create_task(self.run())

    async def exchange(self, request, generation, length):
        if self.control and not self.closing.is_set():
            reader, writer = self.control
            try:
                # At most two exchanges per request, both within the
                # display driver's three-second deadline.
                async with asyncio.timeout(1):
                    writer.write(request)
                    await writer.drain()
                    reply = await reader.readexactly(4)
                    n = int.from_bytes(reply, 'little')
                    if n and n != (length or generation):
                        raise ConnectionError('invalid display reply')
                    if n and length:
                        reply += await reader.readexactly(n)
                    return reply
            except (OSError, asyncio.IncompleteReadError):
                # Never reuse a partially read control reply.
                self.closing.set()
        return Display.ZERO

    async def upload(self, target):
        while True:
            data = await self.queue.get()
            target.write(data)
            await target.drain()
            self.pending -= len(data)
            await self.router.send(self.sid, CREDIT + len(data))

    async def download(self, source):
        while True:
            if self.used >= WINDOW:
                self.resume.clear()
                await self.resume.wait()
            data = await source.read(min(CHUNK, WINDOW-self.used))
            if not data:
                return
            self.used += len(data)
            await self.router.send(self.sid, len(data), data)

    async def run(self):
        path = self.router.path.with_name(f'{self.router.path.stem}-{self.sid}.sock')
        control = path.with_suffix('.ctl')
        proc = writer = None
        display = self.router.display
        fds = ()
        workers = []
        try:
            if self.closing.is_set():
                return
            env = dict(os.environ)
            if display:
                fds = display.attach(self, env, control)
            else:
                for key in ('FL_IO_CONTROL','FL_IO_WINDOW','FL_IO_SNAPSHOT','FL_IO_READBACK',
                            'FL_IO_TOKEN_FD','FL_IO_TOKEN_INDEX'):
                    env.pop(key, None)
            proc = await asyncio.create_subprocess_exec(
                ROOT/'gpu-driver/host-vtest.sh', path, cwd=ROOT, env=env, pass_fds=fds)
            for _ in range(500):
                if self.closing.is_set():
                    return
                if proc.returncode is not None:
                    raise ConnectionError('renderer exited')
                try:
                    reader, writer = await asyncio.open_unix_connection(path)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    await asyncio.sleep(.01)
            else:
                raise TimeoutError('renderer startup')
            if display:
                self.control = await asyncio.open_unix_connection(control)
            print('FL_MUX ready', self.router.path.stem, self.sid, proc.pid, flush=True)
            workers = [asyncio.create_task(self.upload(writer)),
                       asyncio.create_task(self.download(reader)),
                       asyncio.create_task(self.closing.wait())]
            done, _ = await asyncio.wait(workers, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        except OSError as exc:
            print('FL_MUX error', self.sid, exc, flush=True)
        finally:
            self.router.live.pop(self.sid, None)
            for task in workers:
                task.cancel()
            if self.control:
                self.control[1].close()
            if writer:
                writer.close()
            if proc and proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 2)
                except TimeoutError:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
                    await proc.wait()
            await asyncio.gather(*workers, return_exceptions=True)
            if fds:
                display.detach(self)
                control.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            print('FL_MUX closed', self.router.path.stem, self.sid, flush=True)
            with contextlib.suppress(OSError):
                await self.router.send(self.sid, 0)


class Router:
    def __init__(self, path):
        self.path = path
        endpoint = os.getenv('FL_IO_CONTROL')
        self.display = Display(Path(endpoint)) if endpoint else None
        self.live = {}
        self.tasks = set()
        self.finished = asyncio.Event()
        self.writer = None

    async def send(self, sid, size, data=b''):
        self.writer.write(HEADER.pack(sid, size) + data)
        await self.writer.drain()

    async def connect(self, reader, writer):
        if self.writer:
            writer.close()
            return
        self.writer = writer
        last = 0
        try:
            while True:
                sid, size = HEADER.unpack(await reader.readexactly(8))
                client = self.live.get(sid)
                if size == OPEN:
                    if sid <= last:
                        raise ValueError('non-monotonic stream')
                    last = sid
                    if len(self.tasks) >= LIMIT:
                        await self.send(sid, 0)
                        continue
                    client = self.live[sid] = Renderer(self, sid)
                    self.tasks.add(client.task)
                    client.task.add_done_callback(self.tasks.discard)
                elif not size:
                    if client:
                        client.closing.set()
                elif size & CREDIT:
                    n = size - CREDIT
                    if client:
                        if not 0 < n <= client.used:
                            raise ValueError('invalid credit')
                        client.used -= n
                        client.resume.set()
                elif size <= CHUNK:
                    data = await reader.readexactly(size)
                    if client:
                        client.pending += size
                        if client.pending > WINDOW:
                            raise ValueError('stream overrun')
                        client.queue.put_nowait(data)
                else:
                    raise ValueError('invalid frame size')
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            self.finished.set()

    async def serve(self):
        import signal
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, self.finished.set)
        async with contextlib.AsyncExitStack() as stack:
            if self.display:
                await stack.enter_async_context(await asyncio.start_unix_server(
                    self.display.connect, self.display.path))
            await stack.enter_async_context(await asyncio.start_unix_server(self.connect, self.path))
            await self.finished.wait()
        if self.writer:
            self.writer.close()
        for client in list(self.live.values()):
            client.closing.set()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        if self.display:
            self.display.close()


if __name__ == '__main__':
    os.umask(0o077)
    asyncio.run(Router(Path(sys.argv[1])).serve())
