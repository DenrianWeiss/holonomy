"""Index complete, unmodified volumes. No service selection or injected init files."""
import hashlib
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ext4-index'))
from ext4 import collect

MOUNTS = [('system','/'), ('vendor','/vendor'), ('sys_prod','/sys_prod'), ('userdata','/data')]

def snapshot(folder):
    for part in ['ramdisk']+[name for name,_ in MOUNTS]:
        path=folder/(part+'.img')
        h=hashlib.sha256()
        with path.open('rb') as f:
            for chunk in iter(lambda:f.read(4<<20),b''):
                h.update(chunk)
        yield h.hexdigest()+'  '+path.name+'\n'

def index(folder):
    entries={}
    for disk,(name,mount) in enumerate(MOUNTS):
        items=collect(folder/(name+'.img'),mount,disk)
        print(name, len(items), 'entries')
        if disk:
            for path in list(entries):
                if path==mount or path.startswith(mount+'/'):
                    del entries[path]
        entries.update(items)
    return entries

if __name__=='__main__':
    if ''.join(snapshot(Path(sys.argv[1])))!=Path('out/images.sha256').read_text():
        sys.exit('SDK image hash mismatch')
    print('PASS all five source images unchanged')
