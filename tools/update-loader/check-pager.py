"""Verify QEMU reads across both 4 GiB boundaries of the final OTA disk."""
import re
from pathlib import Path
import sys
source,out=map(Path,sys.argv[1:])
image=source/'sys_prod.img'
log=(out/'fl-test.log').read_text(errors='replace')
samples=re.findall(r'FL_SAMPLE (\d+) ([0-9a-f]{16})',log)
if len(samples)!=4 or 'FL_STUB_OK sys_prod pager' not in log:
    sys.exit('Missing guest samples')
with image.open('rb') as f:
    for (at,actual),offset in zip(samples,[0,2**32-4096,2**33-4096,image.stat().st_size-8192]):
        f.seek(offset)
        expected=0
        for byte in f.read(8192):
            expected=(expected*257+byte)%(1<<64)
        if int(at)!=offset or expected!=int(actual,16):
            sys.exit('Pager mismatch at '+str(offset))
        print('PASS sys_prod pager offset',offset)
