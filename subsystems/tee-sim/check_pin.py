"""Verify the commercial PIN discovery sequence within one service lifetime."""
import re
import sys
from pathlib import Path


def check(log, until):
    def latest(name):
        starts = list(re.finditer(rf'ServiceStart started info {name}\(pid (\d+) ', log))
        if not starts:
            raise ValueError(f'{name} missing')
        return starts[-1]

    pin, iam = latest('pin_auth_host'), latest('useriam')
    p, u = pin[1], iam[1]
    for start in (pin, iam):
        if re.search(rf'FL_(?:EXIT|TERMINATE|STOP|ABORT_SITE) pid={start[1]}\b'
                     rf'|ServiceStart started info [\w.-]+\(pid {start[1]} ', log[start.end():]):
            raise ValueError(f'pid={start[1]} exited or reused')
    tail = log[max(pin.end(), iam.end()):]
    call = rf'FL_PIN_CALL pid={p} from={u} code=1 bytes='
    op = rf'FL_PIN_SIM pid={p} ioctl='
    reply = rf'FL_PIN_REPLY pid={u} from={p} code=1 bytes='
    stages = [call + r'100 objects=0 delivery=0\b',
              op + r'40a07401 cmd=\d+ types=2 rc=0 result=0\b',
              op + r'c0a07403 cmd=3 types=0 rc=0 result=0\b',
              reply + r'132 objects=5 delivery=0\b']
    stages += [call + r'(?:96|80) objects=0 delivery=0\b',
               op + r'c0a07403 cmd=1 types=7 rc=0 result=0\b',
               reply + r'64 objects=0 delivery=0\b'] * 5
    stages.append(op + r'c0a07403 cmd=4 types=6 rc=0 result=0\b')
    pos = 0
    for stage in stages:
        hit = re.compile(stage).search(tail, pos)
        if not hit:
            raise ValueError(f'missing {stage}')
        pos = hit.end()
    for pid, exe in ((p, 'hdf_devhost'), (u, 'sa_main')):
        if not re.search(rf'FL_CHECK t={until} pid={pid} name={exe} live=1 threads=[1-9]\d* rc=0\b',
                         tail[pos:]):
            raise ValueError(f'no live sample at {until}s for pid={pid}')
    return f'PASS PIN discovery pid={p} UserIAM={u} five replies, events and live sample at {until}s'


if __name__ == '__main__':
    try:
        print(check(Path(sys.argv[1]).read_text(errors='replace'), int(sys.argv[2])))
    except ValueError as error:
        sys.exit(str(error))
