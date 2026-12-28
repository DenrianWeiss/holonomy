"""Check a single uninterrupted commercial UserIAM bootstrap. No authentication claim."""
import re
import sys
from pathlib import Path


def check(log, until):
    starts = []
    for name in ('cadaemon', 'useriam'):
        events = list(re.finditer(rf'ServiceStart started info {name}\(pid (\d+) ', log))
        if len(events) != 1:
            raise ValueError(f'{name} missing or restarted')
        event = events[0]
        if re.search(rf'FL_(?:EXIT|TERMINATE|STOP|ABORT_SITE) pid={event[1]}\b'
                     rf'|ServiceStart started info [\w.-]+\(pid {event[1]} '
                     rf'|FL_PID_REUSE parent=\d+ child={event[1]}\b', log[event.end():]):
            raise ValueError(f'{name} aborted, exited or changed lifetime')
        starts.append(event)
    daemon, iam = (m[1] for m in starts)
    pos = max(m.end() for m in starts)
    op = rf'FL_IAM_SIM pid={daemon} ioctl='
    for marker in (rf'FL_BINDER_DMA pid={iam} count=1 code=2\b',
                   op + r'40a07401 cmd=2 types=2 rc=0 result=0\b',
                   op + r'c0a07403 cmd=1 types=665 rc=0 result=0 samples=(\d+)\b'):
        hit = re.compile(marker).search(log, pos)
        if not hit:
            raise ValueError(f'missing {marker}')
        pos = hit.end()
    status = re.compile(rf'FL_IAM_STATUS pid={daemon} cmd=1 status=0 samples={hit[1]}\b').search(log, pos)
    if not status:
        raise ValueError('missing matching engine initialization result')
    for pid in (daemon, iam):
        if not re.search(rf'FL_CHECK t={until} pid={pid} name=sa_main live=1 threads=[1-9]\d* rc=0\b',
                         log[status.end():]):
            raise ValueError(f'no live sample at {until}s for pid={pid}')
    return f'PASS UserIAM local bootstrap pid={iam} cadaemon={daemon} live sample at {until}s'


if __name__ == '__main__':
    try:
        print(check(Path(sys.argv[1]).read_text(errors='replace'), int(sys.argv[2])))
    except ValueError as error:
        sys.exit(str(error))
