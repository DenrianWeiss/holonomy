"""Build a page cache of the verified EROFS file bytes without extracting host paths."""
import gzip
import hashlib
import mmap
from pathlib import Path
import stat
import struct
import subprocess
import sys
import zipfile
from contextlib import ExitStack
from extract import directory
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'commercial-loader'))
from ramdisk import newc, pack
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ext4-index'))
from ext4 import collect

B = 4096
PARTS = ('system','vendor','chip_prod','cust','patch')
STRIDE = 1 << 32

def walk(image, mount, cache):
    with image.open('rb') as source, mmap.mmap(source.fileno(),0,access=mmap.ACCESS_READ) as m:
        if m[1024:1028]!=bytes.fromhex('e2e1f5e0') or m[1036]!=12:
            raise ValueError(image)
        meta = struct.unpack_from('<I',m,1064)[0]*B
        seen = {}
        def visit(path, nid):
            if nid in seen:
                if stat.S_ISDIR(seen[nid][0]):
                    raise ValueError('directory cycle')
                yield path, seen[nid]
                return
            start = meta+nid*32
            fmt, count, mode = struct.unpack_from('<HHH',m,start)
            length = struct.unpack_from('<Q' if fmt&1 else '<I',m,start+8)[0]
            layout = (fmt>>1)&7
            physical = struct.unpack_from('<I',m,start+16)[0]*B
            tail = start + (64 if fmt&1 else 32) + (8+4*count if count else 0)
            if length>STRIDE:
                raise ValueError(path)
            def contents():
                if layout in (0,2):
                    inline = length%B if layout==2 else 0
                    data = m[physical:physical+length-inline]+m[tail:tail+inline]
                else:
                    data = subprocess.check_output(['dump.erofs','--cat',f'--nid={nid}',image])
                if len(data)!=length:
                    raise ValueError(path)
                return data
            if stat.S_ISREG(mode):
                entry = (mode,None,length,cache(contents()))
            elif stat.S_ISLNK(mode):
                entry = (mode,contents(),length,[])
            else:
                entry = (mode,b'',0,[])
            seen[nid] = entry
            yield path, entry
            if not stat.S_ISDIR(mode):
                return
            data = contents()
            for offset in range(0,len(data),B):
                block = data[offset:offset+B]
                end = struct.unpack_from('<H',block,8)[0]
                if not 12<=end<=len(block) or end%12:
                    raise ValueError(path)
                for i in range(0,end,12):
                    child, first = struct.unpack_from('<QH',block,i)
                    last = struct.unpack_from('<H',block,i+20)[0] if i+12<end else len(block)
                    if not end<=first<last<=len(block):
                        raise ValueError(path)
                    name = block[first:last].rstrip(b'\0').decode()
                    if not name or '/' in name or '\0' in name:
                        raise ValueError(path)
                    if name not in ('.','..'):
                        yield from visit(path.rstrip('/')+'/'+name,child)
        yield from visit(mount,struct.unpack_from('<H',m,1038)[0])

def build(archive, folder, out):
    with zipfile.ZipFile(archive) as z, z.open('update.bin') as f:
        expected = {n:(length,digest) for n,length,digest in directory(f,z.getinfo('update.bin').file_size)}
    def checked(name):
        path=folder/(name+'.img')
        with path.open('rb') as src:
            h=hashlib.sha256()
            for chunk in iter(lambda:src.read(4<<20),b''):
                h.update(chunk)
        if (path.stat().st_size,h.digest())!=expected[name]:
            raise ValueError('partition digest mismatch '+name)
        return path
    out.mkdir(exist_ok=False)
    blob=checked('ramdisk').read_bytes()
    if blob[:8]!=b'HARMONY!':
        raise ValueError('ramdisk header')
    length=struct.unpack_from('<I',blob,16)[0]
    page=struct.unpack_from('<I',blob,36)[0]
    pack('harmony.ram',newc(gzip.decompress(blob[page:page+length])),out)
    entries={}
    with ExitStack() as stack:
        disks=[stack.enter_context((out/f'pages{i}.img').open('xb')) for i in range(2)]
        def cache(data):
            if not data:
                return []
            size=(len(data)+B-1)//B
            for index,disk in enumerate(disks):
                base=disk.tell()
                if base+size*B<=STRIDE:
                    disk.write(data)
                    disk.write(bytes(-len(data)%B))
                    return [(0,(index*STRIDE+base)//B,size)]
            raise ValueError('cache capacity exceeded')
        for part in PARTS:
            mount={'system':'/', 'patch':'/patch_hw'}.get(part, '/'+part)
            if mount!='/':
                entries={k:v for k,v in entries.items() if not k.startswith(mount+'/')}
            items=dict(walk(checked(part),mount,cache))
            print(part,len(items),flush=True)
            entries.update(items)
        for disk in disks:
            if not disk.tell():
                disk.truncate(B)
            Path(disk.name).chmod(0o444)
    for disk,part in enumerate(('anco_hmos','sys_prod'),2):
        image=checked(part)
        mount='/'+part
        items=collect(image,mount,disk)
        entries={k:v for k,v in entries.items() if not k.startswith(mount+'/')}
        entries.update(items)
        (out/f'pages{disk}.img').symlink_to(image.resolve())
        print(part,len(items),flush=True)
    print('Verified read-only userland. No SDK fallback.')
    pack('harmony.root',entries,out)

if __name__=='__main__':
    build(*map(Path,sys.argv[1:]))
