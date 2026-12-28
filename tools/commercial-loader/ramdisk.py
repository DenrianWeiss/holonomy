"""Read the SDK's newc ramdisk into a local read-only guest file table."""
import gzip, struct, time, posixpath, sys
from pathlib import Path
def newc(raw):
    entries={}
    p=0
    while True:
        if raw[p:p+6]!=b'070701':
            raise ValueError('expected newc')
        fields=[int(raw[p+6+i*8:p+14+i*8],16) for i in range(13)]
        mode,size,n=fields[1],fields[6],fields[11]
        p+=110
        name=raw[p:p+n-1].decode()
        if name=='TRAILER!!!': break
        p=(p+n+3)&~3
        if p+size>len(raw): raise ValueError(name)
        entries[posixpath.normpath('/'+name)]=(mode,raw[p:p+size],size,[])
        p=(p+size+3)&~3
    return entries

# Only the original ramdisk, symlink strings and extent metadata enter BOOTFS.
# Blocks are read by the launcher directly from the four original QEMU drives.
def pack(name, entries, out=Path("out")):
    record=struct.Struct('<512sQQII')
    off=(24+record.size*len(entries)+4095)&~4095
    tmp=out/(name+'.tmp')
    with tmp.open('wb') as rom:
        rom.write(struct.pack('<8sQQ',b'FLROM002',len(entries),int(time.time())))
        for path,(mode,data,size,blocks) in sorted(entries.items()):
            if len(path.encode())>=512:
                raise ValueError(path)
            count=0
            if data is None:
                data=b''.join(struct.pack('<III',*extent) for extent in blocks)
                count=len(blocks)+1
            rom.write(record.pack(path.encode(),off,size,mode,count))
            pos=rom.tell()
            rom.seek(off)
            rom.write(data)
            off=(off+len(data)+15)&~15
            rom.seek(pos)
        rom.truncate(off)
    tmp.replace(out/name)
    print(name,len(entries),'entries',off,'bytes')
def main():
    out=Path('out')
    image_dir=Path(sys.argv[1])
    raw=gzip.decompress((Path(sys.argv[1])/'ramdisk.img').read_bytes())
    from system import index, snapshot
    out.joinpath('images.sha256').write_text(''.join(snapshot(image_dir)))
    pack('harmony.ram',newc(raw))
    pack('harmony.root',index(image_dir))

if __name__=='__main__':
    main()
