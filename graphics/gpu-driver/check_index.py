"""Compare every original index record, payload and disk reference."""
from pathlib import Path
import struct, sys
from overlay import target

root = Path(__file__).resolve().parents[1]
profiles = {
    'system': {target: 'out/venus/src/virtio/vulkan/libvulkan_virtio.so',
               b'/system/lib64/ndk/libxengine.so': 'out/xengine/libxengine.so'},
    'anco': {b'/vendor/anco_spec/vendor/lib/hw/vulkan.hvgr_v210.so':
             'out/anco-arm/sdk/lib/libvulkan_virtio.so',
             b'/vendor/anco_spec/vendor/lib64/hw/vulkan.hvgr_v210.so':
             'out/anco-arm64/sdk/lib/libvulkan_virtio.so'}
}
profiles['combined'] = {**profiles['system'], **profiles['anco']}

def check(source, dest, profile):
    before=(source/'harmony.root').read_bytes()
    after=(dest/'harmony.root').read_bytes()
    magic,n,_=struct.unpack_from('<8sQQ',before)
    if magic!=b'FLROM002' or n>131072 or before[:24]!=after[:24]:
        raise ValueError('header mismatch')
    end=24+536*n
    if before[end:]!=after[end:len(before)]:
        raise ValueError('original payload changed')
    wanted=profiles[profile].copy()
    for i in range(24,end,536):
        if before[i:i+536]==after[i:i+536]:
            continue
        path,off,length,mode,ranges=struct.unpack_from('<512sQQII',after,i)
        name=path.rstrip(b'\0')
        if name not in wanted or path!=before[i:i+512] or before[i+528:i+532]!=after[i+528:i+532]:
            raise ValueError(f'unexpected index change {name!r}')
        replacement=(root/wanted.pop(name)).read_bytes()
        if (ranges or off<len(before) or off%4096 or length!=len(replacement)
                or after[off:off+length]!=replacement):
            raise ValueError(f'invalid payload {name!r}')
    if wanted:
        raise ValueError(f'missing changes {wanted}')
    for file in ['harmony.ram']+[f'pages{i}.img' for i in range(4)]:
        if not (source/file).samefile(dest/file):
            raise ValueError('disk changed '+file)
    print(f'PASS {profile}: {n} records, only {len(profiles[profile])} approved changes')

if __name__=='__main__':
    check(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3])
