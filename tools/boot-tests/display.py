"""Report a console and composer handshake separately from a desktop."""
import re
import sys
from pathlib import Path

def display(log, ota=False):
    hdf_class=111 if ota else 96
    services = {s:int(p) for s,p in re.findall(
        r'ServiceStart started info (composer_host|render_service|hdf_devmgr)\(pid (\d+)',log)}
    composer=services.get('composer_host',-1)
    renderer=services.get('render_service',-1)
    checks={
        'scanout initialized': bool(re.search(r'FL_DISPLAY scanout (?:1024x600|1920x1080|2560x1440) XRGB8888', log)),
        'composer registration policy': f'u:r:composer_host:s0 -> u:object_r:hdf_display_composer_service:s0 class={hdf_class} mask=1 allowed=3' in log,
        'renderer lookup policy': f'u:r:render_service:s0 -> u:object_r:hdf_display_composer_service:s0 class={hdf_class} mask=2 allowed=2' in log,
        'renderer to composer IPC': bool(re.search(
            rf'FL_BINDER pid={renderer} cmd=40406300 target={composer:x}[0-9a-f]{{4}} code=0 bytes=108 offsets=0 .*?FL_BINDER reply pid={renderer} from={composer} bytes=8 value=0 code=0\b',
            log,re.S)),
        'renderer startup notification': f'pid {renderer} key: bootevent.renderservice.ready' in log,
    }
    if ota:
        checks['composer opened fb0'] = bool(re.search(
            rf'FL_DEVICE pid={composer} path=/dev/graphics/fb0 rc=[1-9]\d*\b', log))
        for label,cmd,mask in [('panel info','20','8'),('aging configuration','21','20'),
                               ('partial refresh limits','20','80000')]:
            checks[label] = bool(re.search(rf'FL_PANEL cmd={cmd} id=0 modules={mask} rc=0\b', log))
    for service,exe in [('composer_host','hdf_devhost'),('render_service','render_service'),('hdf_devmgr','hdf_devmgr')]:
        pid=services.get(service,-1)
        samples = [42]
        if 'FL_WINDOW pid1 still running at 600s' in log:
            samples += [84, 174, 294, 594]
        elif 'FL_WINDOW pid1 still running at 300s' in log:
            samples += [84, 174, 294]
        elif 'FL_WINDOW pid1 still running at 180s' in log:
            samples += [84, 174]
        elif 'FL_WINDOW pid1 still running at 90s' in log:
            samples += [84]
        for t in samples:
            checks[f'{service} at {t}s'] = (f'FL_CHECK t={t} pid={pid} name={exe} live=1' in log
                                            and f'FL_STOP pid={pid} ' not in log)
    for name,ok in checks.items():
        print('PASS' if ok else 'FAIL',name)
    return all(checks.values())

if __name__=='__main__':
    sys.exit(not display(Path(sys.argv[1]).read_text(errors='replace'), ota='--ota' in sys.argv))
