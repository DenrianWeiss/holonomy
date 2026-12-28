"""Prepare the locally linked LibLinux DSO, preserving all file-backed load segments."""
from pathlib import Path
import shutil
import struct
import sys

PH = struct.Struct('<IIQQQQQQ')

def header_changes(stream, size):
    header = stream.read(64)
    if len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01' or struct.unpack_from('<HH', header, 16) != (3,183):
        raise ValueError('expected little-endian AArch64 ET_DYN')
    offset, = struct.unpack_from('<Q', header, 32)
    entsize, count = struct.unpack_from('<HH', header, 54)
    if entsize != PH.size or offset < 64 or not count or offset+count*entsize > size:
        raise ValueError('invalid program header table')
    stream.seek(offset)
    changes, loads, metadata = [], [], []
    reservation = None
    for i in range(count):
        kind, flags, pos, va, pa, stored, memory, align = PH.unpack(stream.read(entsize))
        if kind in (2, 0x6474e552):
            metadata.append((kind, va, memory))
        if kind == 0x6474e551 and flags & 1:
            raise ValueError('executable stack')
        if kind != 1:
            continue
        if reservation is not None:
            raise ValueError('unexpected load after reserved module range')
        if flags == 0 and not stored and va and loads:
            # The Fuchsia loader reserves a VMAR up to max(vaddr+memsz)
            # and skips zero-length mappings. End the loader VMAR at the
            # module pool start. The PAL needs its own child VMAR there.
            end = va + memory
            if va < loads[-1][1] or va != pa or va % 4096 or end % 4096 or end >= 1<<64:
                raise ValueError('invalid module reservation')
            reservation = va
            if memory:
                changes.append((offset + i*entsize, PH.pack(1,0,0,va,va,0,0,4096)))
            continue
        if not (memory or stored):
            # GNU ld emits empty PT_LOADs for the empty PAC and jiffies
            # outputs. PT_NULL keeps indices, e_phnum and every offset intact.
            changes.append((offset + i*entsize, bytes(4)))
            continue
        if stored > memory or pos+stored > size or va+memory >= 1<<64:
            raise ValueError('invalid PT_LOAD bounds')
        if (flags & 3) == 3 or align < 4096 or align & (align-1) or (va-pos) % align:
            raise ValueError('unsafe permissions or alignment')
        if loads and va//4096 < (loads[-1][1]+4095)//4096:
            raise ValueError('overlapping or unsorted PT_LOAD pages')
        loads.append((va, va+memory, flags))
    if not loads or loads[0][0] or not any(f & 1 for _,_,f in loads):
        raise ValueError('missing header or code')
    if {t for t,_,_ in metadata} != {2, 0x6474e552}:
        raise ValueError('missing dynamic table or RELRO')
    for kind, address, length in metadata:
        if not length or not any(a <= address and address+length <= (b+4095)//4096*4096
                                 and flags & 4 for a,b,flags in loads):
            raise ValueError('unmapped dynamic table or RELRO')
    return changes, (loads, reservation)

def package(src, dest):
    if src.resolve() == dest.resolve():
        raise ValueError('keep the original Kbuild output')
    with src.open('rb') as f:
        changes, loads = header_changes(f, src.stat().st_size)
    tmp = dest.with_suffix('.so.tmp')
    shutil.copyfile(src, tmp)
    with tmp.open('r+b') as f:
        for pos, data in changes:
            f.seek(pos)
            f.write(data)
        f.seek(0)
        if header_changes(f, tmp.stat().st_size) != ([], loads):
            raise ValueError('load segments changed')
    tmp.replace(dest)
    print('ARM64 ET_DYN,',len(loads[0]),'mapped segments, VMAR end',hex(loads[1] or 0), 'adjusted headers', len(changes))

if __name__ == '__main__':
    package(*map(Path, sys.argv[1:]))
