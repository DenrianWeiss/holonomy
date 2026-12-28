"""Check registration and process lifetime, never infer secure execution."""
from pathlib import Path
import re
import sys


def check(log, require_clock=False, require_rejections=False):
    samples = re.findall(r'FL_CHECK t=(\d+) pid=(\d+) name=teecd live=(\d+) threads=(\d+)', log)
    pids = {p for _, p, _, _ in samples}
    if len(pids) != 1:
        raise ValueError('missing or restarted teecd')
    pid = pids.pop()
    if not any(t == '174' and live == '1' and int(n) >= 4 for t, _, live, n in samples):
        raise ValueError('teecd and agent threads not observed at 174 s')
    if re.search(rf'FL_EXIT pid={pid} ', log):
        raise ValueError('teecd exited')
    if not re.search(rf'FL_DEVICE pid={pid} path=/dev/tc_private rc=\d+\b', log):
        raise ValueError('private device open not observed')
    operations = re.findall(rf'FL_TEE pid={pid} cmd=([0-9a-f]+) rc=(-?\d+)', log)
    if ('c0047423', '0') not in operations or operations.count(('c0107407', '0')) < 3:
        raise ValueError('missing FS size query or three registrations')
    if require_clock and ('c0087411', '0') not in operations:
        raise ValueError('guest time synchronization not observed')
    if require_rejections:
        for code in ('c0047412', 'c0247409'):
            results = {rc for cmd, rc in operations if cmd == code}
            if results != {'0'}:
                raise ValueError(f'{code} expected simulated load success, observed {sorted(results)}')
    return pid, sorted(set((cmd, rc) for cmd, rc in operations if rc != '0'))


if __name__ == '__main__':
    try:
        pid, failed = check(Path(sys.argv[1]).read_text(errors='replace'), '--clock' in sys.argv[2:],
                            '--rejections' in sys.argv[2:])
    except ValueError as e:
        sys.exit('FAIL ' + str(e))
    print('PASS teecd pid', pid, 'FS size, three agent registrations and 174s sample')
    if '--clock' in sys.argv[2:]:
        print('PASS guest wall clock synchronization')
    if '--rejections' in sys.argv[2:]:
        print('PASS native identity and secure file requests explicitly unsupported')
    print('Observed failed ioctls', failed)
