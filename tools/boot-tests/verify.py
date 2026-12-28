"""Require independent PID, IPC and boot evidence from a single cold boot."""
import re
import sys
from pathlib import Path

def boot_notifications(log):
    # A supervisor log record may interrupt the guest before its newline.
    return sorted(set(re.findall(
        r'Handle set param msgId \d+ pid \d+ key: bootevent\.'
        r'((?:[a-zA-Z0-9_]+\.)+(?:ready|started))(?=FL_[A-Z_]+\b|[^\w.]|$)', log)))


def service_window(log, service, pid):
    start = log.rfind(f'ServiceStart started info {service}(pid {pid} ')
    return log[start:] if pid > 0 and start >= 0 else ''


def appspawn_checks(log, pid):
    """Tie all three markers to one AppSpawn process, including after restart."""
    window = service_window(log, 'appspawn', pid)
    return {
        'AppSpawn parameter acknowledgment': bool(re.search(
            rf'FL_LOG {pid} bootevent\.appspawn\.started id:\d+ ret:0\b', window)),
        'AppSpawn ANI VM creation log': f'FL_LOG {pid} ani_vm has been created' in window,
        'AppSpawn epoll listener': f'FL_LISTEN pid={pid} AppSpawn epoll' in window,
    }


def parameter_evidence(log, manager, spawn):
    """Report late processing and peer observations without treating them as a reply."""
    window = service_window(log, 'appspawn', spawn)
    expired = set()
    late = set()
    for marker in re.finditer(
            rf'FL_LOG {spawn} bootevent\.appspawn\.started id:(\d+) ret:105\b|'
            rf'\[pid=1\]\[PARAM\][^\n]*?Handle set param msgId (\d+) pid {spawn} '
            r'key: bootevent\.appspawn\.started(?=FL_|\s|$)', window):
        timeout, handled = marker.groups()
        if timeout:
            expired.add(timeout)
        elif handled in expired:
            late.add(handled)
    if window:
        yield f'AppSpawn pid={spawn} timed out IDs={len(expired)} handled after timeout={len(late)}'
    samgr = service_window(log, 'samgr', manager)
    if samgr:
        observed = bool(re.search(r'SystemWaitParameter bootevent\.samgr\.ready v true ret 0\b', samgr))
        yield f'SAMGR pid={manager} ready observed by waiter={observed}'
    for pid, role, region in ((manager, 'samgr', samgr), (spawn, 'appspawn', window)):
        pending = set()
        for hit in re.finditer(
                rf'FL_BOOT_PARAM pid={pid} service={role} id=(\d+) phase=(request|timeout|reply) '
                r'rc=(-?\d+) elapsed_ms=(\d+)\b', region):
            request, phase, rc, elapsed = hit.groups()
            if phase == 'request':
                pending.add(request)
            elif request in pending:
                yield f'{role} pid={pid} request={request} {phase} rc={rc} elapsed_ms={elapsed}'
                if phase == 'reply':
                    pending.remove(request)


def watcher_registered(log, manager, server, ota):
    """Use the exact SAMGR result if available. Older logs predate FL_SA_RESULT for 3901."""
    if 'permission denied! SA:3901' in log or re.search(r'Publish SA:3901 result:(?!0\b)-?\d+', log):
        return False
    if ota:
        starts = [log.rfind(f'ServiceStart started info {role}(pid {pid} ')
                  for role, pid in (('param_watcher', server), ('samgr', manager))]
        if min(starts) < 0:
            return False
        log = log[max(starts):]
        request = re.search(rf'FL_SA pid={server} op=3 id=3901\b', log)
        if not request:
            return False
        log = log[request.end():]
        if re.search(rf'FL_SA_RESULT pid={server} from=\d+ id=3901\b', log):
            return bool(re.search(rf'FL_SA_RESULT pid={server} from={manager} id=3901 '
                                  r'status=0 delivery=0\b', log))
    receive = re.search(rf'FL_BINDER receive pid={manager} from={server} code=3\b', log)
    if not receive:
        return False
    log = log[receive.end():]
    reply = re.search(rf'FL_BINDER reply pid={server} from={manager} bytes=(\d+) '
                      r'value=(-?\d+) code=3\b', log)
    if not reply or reply.groups() != ('4', '0'):
        return False
    log = log[reply.end():]
    if re.search(r'Publish SA:3901 result:0\b', log):
        return True
    # Old OTA builds can omit the informational Publish log. Require both
    # the watcher's own boot event and an independent invocation by hilogd
    # (checked separately in verify).
    return ota and bool(re.search(
        rf'Handle set param msgId \d+ pid {server} key: bootevent\.param_watcher\.started(?=FL_|\s|$)', log))


def verify(s, strict=True, ota=False):
    classes = 122 if ota else 109
    pids = {name: int(pid) for name,pid in re.findall(
        r'ServiceStart started info (hilogd|samgr|param_watcher|appspawn)\(pid (\d+) ', s)}
    manager = pids.get('samgr', -1)
    server = pids.get('param_watcher', -1)
    client = pids.get('hilogd', -1)
    pids['init'] = 1

    def transaction(code):
        for caller in re.findall(rf'FL_BINDER receive pid={manager} from=(\d+) code={code}\b', s):
            if re.search(rf'FL_BINDER reply pid={caller} from={manager} bytes=4 value=0 code={code}\b', s):
                return True
        return False

    full_install='FL_WINDOW pid1 still running at 1200s' in s
    extended_boot=full_install or 'FL_WINDOW pid1 still running at 900s' in s
    firstboot=extended_boot or 'FL_WINDOW pid1 still running at 600s' in s
    desktop=firstboot or 'FL_WINDOW pid1 still running at 300s' in s
    observed=desktop or 'FL_WINDOW pid1 still running at 180s' in s
    extended=observed or 'FL_WINDOW pid1 still running at 90s' in s
    checks = {
        'Zircon test': 'Boot-test-successful!' in s,
        'commercial PID 1': 'Start init first stage.' in s and 'argv1=--second-stage' in s,
        'boot job': 'boot job boot finish' in s,
        'SAMGR ready setter success log': 'set samgr ready ret : succeed' in service_window(s, 'samgr', manager),
        'HiLog input': bool(re.search(rf'FL_DGRAM received sender=\d+ receiver={client} ', s)),
        'no Binder context self-ping': manager > 0 and not re.search(
            rf'FL_BINDER receive pid={manager} from={manager} code=5f504e47\b',s),
        'Binder ping': transaction('5f504e47'),
        'AddSystemProcess': transaction('14'),
        **appspawn_checks(s, pids.get('appspawn', -1)),
        'PID 1 observation': extended or 'FL_WINDOW pid1 still running at 45s' in s,
        'read-only volumes': all(re.search(rf'FL_DISK id={i} slot=\d+ read-only bytes=[1-9]',s) for i in range(4)),
        'headless hilog': any(f'FL_EXIT pid={p} code=0' in s for p in re.findall(r'FL_EXEC /system/bin/hilog pid=(\d+)',s)),
    }
    failed = set(int(n) for n in re.findall(r'FL_STOP pid=(\d+) ',s))
    checks['core threads without exceptions'] = not failed.intersection(pids.values())
    if strict:
        checks['boot completed'] = bool(re.search(r'bootevent\.boot\.completed(?:=| +value[:=] *)true\b',s))
        checks['no guest exceptions'] = not any(t in s for t in ('FL_FAULT','FL_STOP','FL_ERROR','FL_LAUNCH','KERN: fatal','KERN: exception_handler_worker','KERN: terminating process'))
    if manager > 0 and client > 0 and server > 0:
        def ordered(*markers):
            start = 0
            for marker in markers:
                match = re.search(marker, s[start:])
                if not match:
                    return False
                start += match.end()
            return True
        checks['commercial policy'] = all(m in s for m in (
            f'FL_POLICY version=31 classes={classes} unknown rejected',
            'FL_AV u:r:param_watcher:s0 u:object_r:sa_param_watcher:s0 add=1 get=1',
            'FL_AV u:r:hilogd:s0 u:object_r:sa_param_watcher:s0 add=0 get=1',
            'FL_CONTEXT /system/bin/samgr validated u:r:param_watcher:s0'))
        checks['SA 3901 registration'] = watcher_registered(s, manager, server, ota)
        checks['hilogd query and invoke watcher'] = ordered(
            rf'FL_BINDER receive pid={manager} from={client} code=c\b',
            rf'FL_BINDER reply pid={client} from={manager} bytes=28 .*code=c\b',
            rf'FL_BINDER pid={client} cmd=40406300 target={server:x}[0-9a-f]{{4}} code=1\b',
            rf'FL_BINDER receive pid={server} from={client} code=1\b',
            rf'FL_BINDER reply pid={client} from={server} bytes=4 value=0 code=1\b')
    else:
        checks['service identities'] = False
    samples = [(36, True), (42, True), (84, extended), (174, observed),
               (294, desktop), (594, firstboot), (894, extended_boot), (1194, full_install)]
    for sec, expected in samples:
        if not expected:
            continue
        for name in ('init','hilogd','samgr','param_watcher','appspawn'):
            exe = 'sa_main' if name == 'param_watcher' else name
            checks[f'{name} at {sec}s']=bool(re.search(
                rf'FL_CHECK t={sec} pid={pids.get(name,-1)} name={exe} live=1 threads=[1-9]',s))
    submitted = boot_notifications(s)
    print('Reported boot events', ', '.join(submitted))
    for line in parameter_evidence(s, manager, pids.get('appspawn', -1)):
        print('INFO', line)
    for name,ok in checks.items():
        print('PASS' if ok else 'FAIL',name)
    return all(checks.values())

if __name__=='__main__':
    sys.exit(not verify(Path(sys.argv[1]).read_text(errors='replace'), ota='--ota' in sys.argv))
