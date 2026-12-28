"""Compare an ARM64 driver with available objects without loading or changing it."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

llvm, module, root = map(Path, sys.argv[1:])
def nm(path, *flags):
    lines = subprocess.check_output([llvm/'llvm-nm', *flags, path], text=True)
    return {f[-1] for line in lines.splitlines() if len(f:=line.split()) >= 2}

def versions(data):
    if len(data)%64:
        raise ValueError('invalid ARM64 __versions length')
    result = {}
    for crc,raw in struct.iter_unpack('<Q56s',data):
        name = raw.split(b'\0')[0].decode('ascii')
        if not name or name in result or crc > 0xffffffff:
            raise ValueError('invalid module symbol entry')
        result[name] = crc
    return result

with module.open('rb') as f:
    elf = f.read(20)
if elf[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<HH',elf,16)!=(1,183):
    sys.exit('Expected ARM64 ELF relocatable object')
with tempfile.TemporaryDirectory() as tmp:
    dest=Path(tmp)
    subprocess.run([llvm/'llvm-objcopy','--dump-section',f'__versions={dest}/versions',
                    '--dump-section',f'.modinfo={dest}/info',module,dest/'copy.o'],check=True)
    crc=versions((dest/'versions').read_bytes())
    info=(dest/'info').read_bytes().split(b'\0')
    print(next(line.decode() for line in info if line.startswith(b'vermagic=')))
needed=nm(module,'--undefined-only')
runner=nm(root/'runner','--defined-only')
arch=nm(root/'kbuild/liblinux-arch.a','--defined-only','--extern-only')
pal=nm(root/'zircon-pal.a','--defined-only','--extern-only')
tls={'liblinux_preempt_key','liblinux_preempt_offset','liblinux_thread_key','liblinux_thread_offset'}
print('Imports',len(needed),'version entries',len(crc))
for title, names in [('Runner name matches',needed & runner),
                     ('Additional archive names',needed & (arch|pal) - runner),
                     ('HM TLS ABI required by binary',needed & tls),
                     ('Other missing names',needed - runner - arch - pal - tls)]:
    print(title,len(names),*sorted(names))
for key in sorted(crc):
    if key.startswith('liblinux_'):
        print('Module expects',key,hex(crc[key]))
print('Inventory only. No module loader, relocation or export CRC compatibility verified.')
