"""Create a separate diagnostic boot directory, altering only selected graphics files."""
import hashlib, os, stat, struct, sys
from pathlib import Path

target = b'/vendor/lib64/passthrough/vulkan.hvgr_v210.so'
def icd_bytes(driver):
    data = driver.read_bytes()
    if data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x03\0\xb7\0' or b'vk_icdGetInstanceProcAddr\0' not in data:
        raise ValueError('expected AArch64 Vulkan ICD')
    return data

def overlay(source, dest, driver):
    install(source, dest, {target: icd_bytes(driver)})

def install(source, dest, files):
    allowed = {target, b'/system/lib64/ndk/libxengine.so',
               b'/vendor/anco_spec/vendor/lib/hw/vulkan.hvgr_v210.so',
               b'/vendor/anco_spec/vendor/lib64/hw/vulkan.hvgr_v210.so'}
    if not files or not files.keys() <= allowed:
        raise ValueError('unexpected graphics target')
    index = bytearray((source/'harmony.root').read_bytes())
    magic,n,_ = struct.unpack_from('<8sQQ',index)
    if magic != b'FLROM002' or n>131072 or len(index)<24+536*n:
        raise ValueError('bad index')
    for path,data in files.items():
        matches = [i for i in range(24,24+536*n,536) if index[i:i+512].split(b'\0')[0]==path]
        if len(matches)!=1:
            raise ValueError('expected exactly one driver path')
        pos = matches[0]+512
        mode = struct.unpack_from('<I',index,pos+16)[0]
        if not stat.S_ISREG(mode):
            raise ValueError('expected regular driver')
        index.extend(bytes(-len(index)%4096))
        struct.pack_into('<QQII',index,pos,len(index),len(data),mode,0)
        index.extend(data)
    dest.mkdir(parents=True,exist_ok=True)
    if dest.samefile(source):
        raise ValueError('separate directory required')
    for name in ['harmony.ram']+[f'pages{i}.img' for i in range(4)]:
        src=(source/name).resolve(strict=True)
        link=dest/name
        if not link.is_symlink():
            link.symlink_to(src)
        elif link.resolve()!=src:
            raise ValueError('stale input '+name)
    tmp=dest/'harmony.root.new'
    with tmp.open('xb') as f:
        f.write(index)
    os.replace(tmp,dest/'harmony.root')
    for path,data in files.items():
        print(path.decode(),len(data),hashlib.sha256(data).hexdigest())

if __name__=='__main__':
    overlay(*map(Path,sys.argv[1:]))
