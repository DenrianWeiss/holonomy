"""Compare indexed bytes, including symlinks, with erofs-utils on the source."""
from pathlib import Path
import struct
import subprocess
import sys
import shutil
from index_io import chunks

source, out = map(Path, sys.argv[1:])
index = (out/'harmony.root').read_bytes()
magic, count, epoch = struct.unpack_from('<8sQQ',index)
if magic != b'FLROM002' or not 0<count<=131072:
    raise ValueError('bad root index')
wanted = {'/init', '/system/bin/init', '/system/lib/ld-musl-aarch64.so.1',
          '/system/bin/render_service', '/system/bin/appspawn','/system/app/SceneBoard/SceneBoard.hap',
          '/sys_prod/etc/cust/system_layer.cfg','/sys_prod/etc/appspawn/appspawn_prelink_dso_list',
          '/sys_prod/variant/region_comm/china/ai_model/llm/model_1.omc.baseconf'}
for i in range(count):
    name, off, size, mode, n = struct.unpack_from('<512sQQII',index,24+536*i)
    name = name.rstrip(b'\0').decode()
    if name not in wanted:
        continue
    data=b''.join(chunks(out,index,off,size,n))
    if name.startswith('/sys_prod/'):
        debugfs=shutil.which('debugfs') or '/opt/homebrew/opt/e2fsprogs/sbin/debugfs'
        original=subprocess.check_output([debugfs,'-R','cat '+name[9:],source/'sys_prod.img'])
    else:
        original=subprocess.check_output(['dump.erofs','--cat','--path='+name,source/'system.img'])
    if data!=original:
        raise ValueError('content mismatch '+name)
    print('PASS',name,len(data))
    wanted.remove(name)
if wanted:
    sys.exit('Missing '+str(wanted))
