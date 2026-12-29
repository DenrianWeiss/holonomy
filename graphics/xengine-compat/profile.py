"""Build an opt-in generic graphics profile from the unmodified OTA index."""
from pathlib import Path
import os, subprocess, sys, tempfile
base = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(base/'gpu-driver'),str(base/'update-loader')]
from drivers import chunks, entries
from overlay import install, target, icd_bytes

xeg = b'/system/lib64/ndk/libxengine.so'

def public(path):
    nm = os.environ.get('LLVM_NM','llvm-nm')
    output = subprocess.check_output([nm,'--defined-only','-D',path],text=True)
    return {line.split()[-1] for line in output.splitlines()
            if ' T HMS_XEG_' in line}

def profile(source, dest, driver, compat):
    files = {target:icd_bytes(driver)}
    data = compat.read_bytes()
    if data[:6]!=b'\x7fELF\x02\x01' or data[16:20]!=b'\x03\0\xb7\0':
        raise ValueError('expected AArch64 ELF shared object')
    with tempfile.TemporaryDirectory() as tmp:
        original = Path(tmp)/'original.so'
        for name,entry in entries(source,'harmony.root'):
            if name.encode()==xeg:
                original.write_bytes(b''.join(chunks(source,*entry)))
                break
        wanted=public(original)
        provided=public(compat)
        if not wanted or wanted!=provided:
            raise ValueError(f'public XEngine ABI mismatch {wanted ^ provided}')
        print(f'PASS {len(wanted)} XEngine function names match OTA')
    files[xeg]=data
    install(source,dest,files)

if __name__=='__main__':
    profile(*map(Path,sys.argv[1:]))
