"""Check that staging rejects malformed segment layouts on the actual linked ELF."""
from io import BytesIO
from pathlib import Path
from package import PH, header_changes
import struct
import sys

src = Path(sys.argv[1])
size = src.stat().st_size
with src.open('rb') as f:
    first = f.read(65536)
changes, loads = header_changes(BytesIO(first), size)
off, = struct.unpack_from('<Q', first, 32)
num, = struct.unpack_from('<H', first, 56)
entries = [(pos, PH.unpack_from(first, pos)) for pos in range(off, off+num*PH.size, PH.size)]
segments = [(pos, row) for pos, row in entries if row[0] == 1 and row[6]]
relro = next(e for e in entries if e[1][0] == 0x6474e552)

def reject(entry, index, value):
    pos, old = entry
    bad = bytearray(first)
    row = list(old)
    row[index] = value
    PH.pack_into(bad, pos, *row)
    try:
        header_changes(BytesIO(bad), size)
    except ValueError:
        return
    sys.exit('Invalid layout accepted')

reject(segments[0], 1, 7)
reject(segments[1], 3, 0)
reject(segments[1], 2, size)
reject(segments[1], 6, 1)
reject(segments[0], 7, 4095)
reject(relro, 6, 1 << 40)
reservation = next(e for e in entries if e[1][0] == 1 and not e[1][1] and not e[1][5] and e[1][3])
reject(reservation, 3, 1)
reject(reservation, 6, (1 << 64)-1)
print('PASS segment bounds, permissions, alignment, order and RELRO negative controls')
