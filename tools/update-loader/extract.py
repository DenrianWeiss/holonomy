"""Read the type-5, 87-byte component directory in a commercial v4 full OTA."""
import hashlib
import os
from pathlib import Path
import struct
import sys
import zipfile

PARTS = {'ramdisk', 'system', 'vendor', 'sys_prod', 'chip_prod', 'cust', 'patch', 'anco_hmos', 'ai_model'}

def directory(f, size):
    header = f.read(180)
    kind, length, end, version = struct.unpack_from('<HHII', header)
    table, n = struct.unpack_from('<HH', header, 176)
    if (kind, length, version, table) != (1, 136, 4, 5) or end != 180+n+16 or n%87:
        raise ValueError('unsupported component directory')
    entries = []
    for i in range(n//87):
        record = f.read(87)
        name = record[:32].split(b'\0')[0].decode('ascii')
        length, digest = struct.unpack_from('<Q32s', record, 47)
        if not name.startswith('/') or not length:
            raise ValueError('invalid component')
        entries.append((name[1:], length, digest))
    if f.read(16) != b'update/info.bin\0':
        raise ValueError('missing info')
    tag, length = struct.unpack('<HI', f.read(6))
    if tag != 8 or f.tell()+length+sum(row[1] for row in entries) != size:
        raise ValueError('bad payload length')
    f.read(length)
    return entries

def extract(archive, dest):
    dest.mkdir(parents=True, exist_ok=False)
    with zipfile.ZipFile(archive) as z, z.open('update.bin') as f:
        # Reading to EOF checks the ZIP CRC independently of component hashes.
        for entry in z.infolist():
            if entry.filename != 'update.bin':
                with z.open(entry) as other:
                    while other.read(1<<20):
                        pass
        print(z.read('VERSION.mbn').decode(), z.read('package_info').decode())
        entries = directory(f, z.getinfo('update.bin').file_size)
        if len(set(z.namelist())) != len(z.namelist()) or len({k for k,_,_ in entries}) != len(entries):
            raise ValueError('duplicate archive or component name')
        failures = []
        for name, length, digest in entries:
            path = dest/(name+'.img') if name in PARTS else None
            h = hashlib.sha256()
            with open(path if path else os.devnull, 'xb' if path else 'wb') as out:
                left = length
                while left:
                    data = f.read(min(4<<20, left))
                    if not data:
                        raise EOFError(name)
                    if path:
                        out.write(data)
                    h.update(data)
                    left -= len(data)
            if h.digest() != digest:
                failures.append(name)
                print('FAIL component digest', name, file=sys.stderr, flush=True)
                if path:
                    path.rename(path.with_suffix('.invalid'))
                continue
            if path:
                path.chmod(0o444)
                print(h.hexdigest(), path.name, length, flush=True)
        if f.read(1):
            raise ValueError('unexpected tail')
        if failures:
            raise ValueError('digest mismatch '+str(failures))
        print('PASS',len(entries),'component digests and ZIP entry CRC. Publisher signature unchecked.')

if __name__ == '__main__':
    extract(Path(sys.argv[1]), Path(sys.argv[2]))
