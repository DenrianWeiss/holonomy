"""Read ext4 directory and extent metadata only. Keep file payloads on original disks."""
from mmap import mmap, ACCESS_READ
from struct import unpack_from
import stat

BLOCK = 4096
def u16(buf, at):
    return unpack_from('<H', buf, at)[0]
def u32(buf, at):
    return unpack_from('<I', buf, at)[0]

def collect(path, mount, disk):
    nodes = {}
    with path.open('rb') as f, mmap(f.fileno(), 0, access=ACCESS_READ) as volume:
        sb = volume[1024:2048]
        if u16(sb,56) != 0xef53 or u32(sb,24) != 2 or len(volume) > (2**34 if disk == 3 else 2**32):
            raise ValueError('expected 4K non-sparse SDK ext4 partition')
        group_size, inode_size = u32(sb,40), u16(sb,88)
        desc_size = max(32, u16(sb,254))
        def inode(number):
            if not 0 < number <= u32(sb,0):
                raise ValueError('invalid inode')
            group, slot = divmod(number-1, group_size)
            desc = BLOCK + group * desc_size
            table = u32(volume,desc+8)
            if desc_size >= 64:
                table += u32(volume,desc+40) << 32
            pos = table * BLOCK + slot * inode_size
            return volume[pos:pos+inode_size]

        def extents(buf, depth=None):
            magic, count, _, level = unpack_from('<HHHH',buf)
            if magic != 0xf30a or (depth is not None and level != depth) or level > 5 or (1+count)*12 > len(buf):
                raise ValueError('unsupported extent tree')
            for i in range(1,count+1):
                if level:
                    block = u32(buf,12*i+4) + (u16(buf,12*i+8)<<32)
                    yield from extents(volume[block*BLOCK:(block+1)*BLOCK],level-1)
                else:
                    start, size, hi, lo = unpack_from('<IHHI', buf, 12*i)
                    if size > 32768: # Unwritten extents are holes.
                        continue
                    block = lo + (hi<<32)
                    if not size or (block+size)*BLOCK > len(volume):
                        raise ValueError('invalid block range')
                    yield start, disk * (2**20) + block, size

        def visit(name,number):
            if name in nodes or len(name.encode())>=512:
                raise ValueError(name)
            raw = inode(number)
            mode = u16(raw,0)
            length = u32(raw,4)+(u32(raw,108)<<32)
            blocks = []
            data = b''
            if stat.S_ISLNK(mode) and length<60 and not u32(raw,32)&0x80000:
                data = raw[40:40+length]
            elif length and (stat.S_ISDIR(mode) or stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                blocks = list(extents(raw[40:100]))
                if not stat.S_ISREG(mode):
                    if length > 16*1024**2:
                        raise ValueError(name)
                    blob = bytearray(length)
                    for logical,base,n in blocks:
                        p=(base-disk*2**20)*BLOCK
                        size=min(n*BLOCK,length-logical*BLOCK)
                        blob[logical*BLOCK:logical*BLOCK+size]=volume[p:p+size]
                    data=bytes(blob)
            if stat.S_ISDIR(mode):
                nodes[name]=(mode,b'',0,[])
                for block in range(0,len(data),BLOCK):
                    off=block
                    while off<block+BLOCK:
                        child,rec,n,_=unpack_from('<IHBB',data,off)
                        if rec<8+n or off+rec>block+BLOCK:
                            raise ValueError(name)
                        if child:
                            part=data[off+8:off+8+n].decode()
                            if '/' in part or not part:raise ValueError(part)
                            if part not in ('.','..'):
                                visit(name.rstrip('/')+'/'+part,child)
                        off+=rec
            elif stat.S_ISREG(mode):
                nodes[name]=(mode,None,length,blocks)
            else:
                nodes[name]=(mode,data,len(data),[])
        visit(mount,2)
    return nodes
