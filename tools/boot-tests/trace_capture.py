"""Keep UART and VirtIO raw captures. Merge complete lines for boot observers."""
class TraceCapture:
    def __init__(self, target):
        self.target = target
        self.sources = [target.with_name(n) for n in ('uart.log', 'virtio.log')]
        self.offsets = [0, 0]
        for path in self.sources:
            path.write_bytes(b'')

    def drain(self, final=False):
        # Streams have no common timestamp. Preserve order within each
        # stream, never splice a partial line into the other stream.
        for i, path in enumerate(self.sources):
            with path.open('rb') as src:
                src.seek(self.offsets[i])
                data = src.read() if final else src.read(256 * 1024)
                if not data:
                    continue
                end = len(data) if final else data.rfind(b'\n') + 1
                if not end and len(data) < 256 * 1024:
                    continue
                end = end or len(data)
                with self.target.open('ab') as dst:
                    dst.write(data[:end])
                    if data[end-1] != 10:
                        dst.write(b'\n')
                self.offsets[i] += end
