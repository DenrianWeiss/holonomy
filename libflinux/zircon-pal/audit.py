"""Separate Kbuild scope, PAL coverage, and retained runner code."""
from pathlib import Path
import re
import subprocess
import sys

out = Path('out')
k = out/'kbuild'
objs = (k/'objects').read_text().splitlines()
external = set((k/'external').read_text().splitlines())
pal = {s for s in external if s.startswith('liblinux_pal_')}
symbols = subprocess.check_output([sys.argv[1], '--defined-only', out/'runner'], text=True)
defined = {line.split()[-1] for line in symbols.splitlines() if line.strip()}
link = (out/'runner.map').read_text()
retained = re.findall(r'liblinux-arch\.a\(([^)]+)\):\(\.text\.([^)]+)\)',link)
print('Built objects',len(objs),'external references',len(external),'PAL references',len(pal))
print('Linked objects',sorted({o for o,_ in retained}))
print('Linked PAL definitions',sorted(pal&defined))
missing = sorted(pal-defined)
(k/'pal-unlinked.txt').write_text(''.join(name+'\n' for name in missing))
print('Not linked',len(missing),'PAL symbols')
required={'__arch_copy_to_user','__arch_copy_from_user','strncpy_from_user_nofault',
          'liblinux_vfs_open','liblinux_vfs_read','liblinux_vfs_close',
          'liblinux_vfs_fstat','liblinux_ksys_fstatat','ksys_ioctl','ksys_getdents64',
          'ksys_fsync','ksys_mkdir','ksys_unlink','ksys_symlink','ksys_rename','ksys_access',
          'ksys_write','ksys_lseek','do_sys_open','yield','sched_getaffinity','sched_setaffinity',
          'zircon_linux_task_affinity','liblinux_actv_task_struct_get',
          'zircon_linux_bind','zircon_linux_pid','zircon_linux_tid','ksys_statfs','ksys_rmdir'}
if required-{s for _,s in retained}:
    sys.exit('Missing liblinux code '+str(sorted(required-{s for _,s in retained})))
raw_tls={'liblinux_thread_offset','liblinux_thread_key','liblinux_preempt_offset','liblinux_preempt_key'}
if raw_tls & external:
    sys.exit('Unexpected HM raw TLS dependencies '+str(sorted(raw_tls & external)))
if not {'fl_linux_bsearch', 'lnxbase_default_clocksource'} <= defined or 'linux-bsearch.o:(.text)' not in link:
    sys.exit('Missing kernel index search or DevHost clocksource')
print('PASS Linux core file index search and DevHost clocksource')
print('PASS Kbuild uaccess, VFS, task context and scheduler text in runner')
print('PASS no HM raw TLS imports in the rebuilt architecture objects')
objdump = Path(sys.argv[1]).with_name('llvm-objdump')
asm = subprocess.check_output([objdump, '-d', k/'liblinux-arch.a'], text=True)
if 'tpidrro_el0' in asm.lower() or 'fl_virtual_cpu' not in external:
    sys.exit('Expected guest CPU lookup instead of HongMeng TPIDRRO_EL0')
print('PASS PAL virtual CPU lookup, no HongMeng CPU register reads')
