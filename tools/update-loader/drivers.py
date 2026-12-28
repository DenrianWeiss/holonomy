"""Inventory driver ABI evidence in indexed files without loading guest code."""
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
from index_io import chunks

def entries(base, name):
    index=(base/name).read_bytes()
    magic,count,_=struct.unpack_from('<8sQQ',index)
    if magic!=b'FLROM002' or count>131072:
        raise ValueError(name)
    for i in range(count):
        raw,off,size,mode,n=struct.unpack_from('<512sQQII',index,24+536*i)
        path=raw.rstrip(b'\0').decode()
        if not stat.S_ISREG(mode):
            continue
        yield path,(index,off,size,n)

def inspect(base, llvm):
    names=re.compile(r'(?:^|/)(?:[^/]*devhost[^/]*|liblinux(?:\.so.*)?|[^/]*lnxbase[^/]*|libdh[-_][^/]*|ldk|[^/]*\.ko(?:\..*)?)$',re.I)
    keys=[b'liblinux_pal_',b'liblinux_kernel_init',b'liblinux_thread_key',b'dh-lnxbase',b'dh_lnxbase',b'liblinux.so',b'libdh_linux',b'libdh-linux',b'/bin/devhost.elf',b'dh_backend_init',b'/proc/devhost',b'liblinux_preempt_key']
    with tempfile.TemporaryDirectory() as tmp:
        binary=Path(tmp)/'file'
        for table in ['harmony.ram','harmony.root']:
            files=elf=0
            for path,entry in entries(base,table):
                files+=1
                found=set()
                tail=header=b''
                for block in chunks(base,*entry):
                    if not header:
                        header=block[:4]
                    piece=tail+block
                    found.update(k for k in keys if k not in found and k in piece)
                    tail=piece[-64:]
                executable=header==b'\x7fELF'
                elf+=int(executable)
                hits=[s.decode() for s in keys if s in found]
                if not (names.search(path) or hits or path.endswith('/libhdf_host.z.so')):
                    continue
                print(path, 'ELF' if executable else 'data',*hits,flush=True)
                if not executable:
                    continue
                data=b"".join(chunks(base,*entry))
                binary.write_bytes(data)
                def tool(name,*opts):
                    return subprocess.check_output([llvm/name,*opts,binary],text=True,errors='replace')
                if path.endswith('.ko'):
                    print(*[s.decode(errors='replace') for s in data.split(b'\0') if s.startswith(b'vermagic=')])
                    imports=tool('llvm-nm','-u').splitlines()
                    print(len(imports),'imports')
                    print(*[s.strip() for s in imports if 'liblinux' in s],sep='\n')
                else:
                    print('NEEDED',*re.findall(r'Shared library: \[(.*?)\]',tool('llvm-readelf','-d')))
                    for line in tool('llvm-nm','-D').splitlines():
                        if 'liblinux_' in line:
                            print(line)
            print(table, files,'regular files',elf,'ELF')
if __name__=='__main__':
    inspect(*map(Path,sys.argv[1:]))
