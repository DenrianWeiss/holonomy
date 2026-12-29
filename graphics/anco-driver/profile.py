"""Validate the two Android HAL variants against the indexed commercial pair."""
import os, re, struct, subprocess, sys, tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root/'gpu-driver'),str(root/'update-loader')]
from drivers import chunks, entries
from overlay import install

def inspect(path, bits):
    data=path.read_bytes()
    machine={32:40,64:183}[bits]
    if (data[:6]!=b'\x7fELF'+bytes([bits//32,1]) or
            struct.unpack_from('<HH',data,16)!=(3,machine)):
        raise ValueError(f'expected little endian ARM{bits} shared object')
    reader=os.environ.get('LLVM_READELF','llvm-readelf')
    dyn=subprocess.check_output([reader,'-W','--dyn-syms','-d',path],text=True)
    if '(RUNPATH)' in dyn or '(RPATH)' in dyn:
        raise ValueError('unexpected library search path')
    if not re.search(rf'\b{ {32:128,64:248}[bits]}\s+OBJECT\s+GLOBAL\s+DEFAULT\s+\d+\s+HMI$',dyn,re.M):
        raise ValueError('missing Android hwvulkan_module_t')
    for symbol in ('vk_icdGetInstanceProcAddr','vk_icdNegotiateLoaderICDInterfaceVersion'):
        if not re.search(r'FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+'+symbol+'$',dyn,re.M):
            raise ValueError('missing '+symbol)
    deps=set(re.findall(r'Shared library: \[(.*?)\]',dyn))
    if 'libnativewindow.so' not in deps or 'libc++_shared.so' in deps:
        raise ValueError('incompatible Android dependencies')
    return data,deps

def profile(source,dest,arm,arm64):
    wanted={f'/vendor/anco_spec/vendor/{lib}/hw/vulkan.hvgr_v210.so':(bits,path)
            for lib,bits,path in [('lib',32,arm),('lib64',64,arm64)]}
    replacements={}
    with tempfile.TemporaryDirectory() as tmp:
        original=Path(tmp)/'original.so'
        for name,entry in entries(source,'harmony.root'):
            if name not in wanted:
                continue
            bits,path=wanted[name]
            original.write_bytes(b''.join(chunks(source,*entry)))
            _,old=inspect(original,bits)
            data,deps=inspect(path,bits)
            print(f'ARM{bits} Android HAL and ICD exports verified. Additional dependencies:',
                  *sorted(deps-old))
            replacements[name.encode()]=data
    if len(replacements)!=2:
        raise ValueError('incomplete original HAL pair')
    install(source,dest,replacements)

if __name__=='__main__':
    profile(*map(Path,sys.argv[1:]))
