"""Check milestones of one OTA capture. Never infer a desktop from service logs."""
from pathlib import Path
import re
import sys

from integrated import usb_netlink

def subsystem_samples(log):
    """Count emitted samples only. Avoid printing paths, payloads or user identifiers."""
    from collections import Counter
    for name, pattern in (
        ('board', r'FL_DEVICE pid=1(?: tid=\d+)? path=/sys_prod/etc/param/00_qemu_virt\.para (rc=-?\d+)'),
        ('publication_request', r'FL_SA pid=\d+ op=3 id=(1190|4700)\b'),
        ('fanotify', r'FL_FANOTIFY (nr=\d+ flags=[0-9a-f]+ mask=[0-9a-f]+ rc=-?\d+)'),
        ('tmpfs', r'FL_TMPFS (pool=\d+ flags=[0-9a-f]+ rc=-?\d+)'),
        ('qos', r'FL_QOS pid=\d+ (op=\d+ size=\d+ rc=-?\d+)'),
        ('parameter', r'FL_BOOT_PARAM pid=\d+ service=(\w+) id=\d+ phase=(\w+) rc=(-?\d+)'),
        ('prelink', r'FL_PRELINK pid=\d+ (op=\d+ (?:rc|reserve)=-?\d+)'),
        ('relro', r'FL_RELRO_MAP pid=\d+ (type=\d+ prot=\d+)'),
        ('dispatch', r'FL_ABI_GAP nr=(\d+) pid=\d+ count=\d+'),
        ('ENOSYS', r'FL_SVC (\d+) pid=\d+ [^\r\n]*? -> -38\b'),
    ):
        for key, n in sorted(Counter(re.findall(pattern, log)).items()):
            fields = ' '.join(key) if isinstance(key, tuple) else key
            yield f'ABI {name} {fields} samples={n}'
    dispatch = len(re.findall(r'FL_ACCOUNT_DISPATCH pid=\d+ tid=\d+ create_user=1\b', log))
    route = log.count('FL_BINDER_REPLY_OPEN ')
    terminal = log.count('FL_BINDER terminal ')
    latency = re.findall(r'FL_INSTALL_LATENCY [^\r\n]*? ms=(\d+) delivery=(-?\d+)', log)
    worst = max((int(ms) for ms, _ in latency), default=None)
    failures = sum(int(rc) != 0 for _, rc in latency)
    yield (f'ABI binder create_user={dispatch} route_errors={route} terminal_errors={terminal} '
           f'latency_samples={len(latency)} max_ms={worst} delivery_errors={failures}')


def package_scan(log, paths):
    launches = re.findall(r'ServiceStart started info foundation\(pid (\d+) ', log)
    if not launches:
        return
    pid = launches[-1]
    recorded = re.findall(rf'FL_PACKAGE pid={pid} hap_hsp_opens=(\d+) unique_indexed=(\d+)\b', log)
    if recorded:
        opens, unique = max((int(n), int(u)) for n, u in recorded)
        yield f'foundation last package sample: {opens} opens, {unique} distinct indexed files'
    observed = set(re.findall(
        rf'FL_DEVICE pid={pid}(?: tid=\d+)? path=(/system/app/SceneBoard/[^\s]+) rc=[1-9]\d*\b', log))
    packages = {path for path in paths if path.startswith('/system/app/SceneBoard/')}
    for ext in ('.hap', '.hsp'):
        expected = {path for path in packages if path.endswith(ext)}
        if expected:
            yield f'SceneBoard {ext} files opened: {len(expected & observed)}/{len(expected)}'
    yield from scene_opens(log, pid)


def scene_opens(log, pid):
    """Report observed order only. A call stack cannot certify an install."""
    account = re.search(rf'FL_ACCOUNT_CALL pid={pid} from=\d+ code=0\b', log)
    frames = {}
    for sample, module in re.findall(
            rf'FL_SCENE_FRAME pid={pid} sample=(\d+) #\d+ pc [0-9a-f]+ ([\w.-]+)', log):
        modules = frames.setdefault(sample, [])
        if module not in modules:
            modules.append(module)
    for event in re.finditer(
            rf'FL_SCENE_OPEN pid={pid} tid=\d+ sample=(\d+) rc=(-?\d+)\b', log):
        sample, rc = event.groups()
        phase = 'no account call observed'
        if account:
            phase = ('before' if event.start() < account.start() else 'after') + ' first code 0'
        names = ', '.join(frames.get(sample, [])) or 'unresolved'
        yield f'SceneBoard main HAP open {sample}, {phase}, unwind={rc}, modules={names}'


def service_resources(log):
    """Report observations per process lifetime, never summed across PID reuse."""
    current = {}
    rows = []
    events = re.compile(
        r'FL_FORK_CHILD pid=(?P<birth>\d+) mappings='
        r'|ServiceStart started info (?P<service>[\w.-]+)\(pid (?P<start>\d+) '
        r'|FL_THREAD pid=(?P<worker>\d+) tid=(?P<tid>\d+)\b'
        r'|FL_CHECK t=(?P<time>\d+) pid=(?P<sample>\d+) name=\S+ live=1 threads=(?P<n>\d+)\b'
        r'|FL_RESOURCES t=\d+ pid=(?P<task>\d+) private=(?P<priv>\d+) '
        r'scaled_shared=(?P<shared>\d+) handles=(?P<handles>\d+)\b'
        r'|FL_(?:EXIT|TERMINATE|STOP) pid=(?P<end>\d+)\b')
    for e in events.finditer(log):
        if e['end']:
            current.pop(e['end'], None)
            continue
        pid = e['birth'] or e['start'] or e['worker'] or e['sample'] or e['task']
        # init can report its successful fork before the child has
        # restored its VM. Pair either ordering, but never two births.
        if (pid not in current or (e['birth'] and current[pid]['born']) or
                (e['start'] and current[pid]['name'])):
            row = dict(pid=pid, name='', born=False, created=0, tids=set(), threads=0,
                       priv=0, shared=0, handles=0, samples=0, last_live=None)
            rows.append(row)
            current[pid] = row
        row = current[pid]
        if e['birth']:
            row['born'] = True
        elif e['start']:
            row['name'] = e['service']
        elif e['worker']:
            row['created'] += 1
            row['tids'].add(int(e['tid']))
        elif e['sample']:
            row['last_live'] = e['time']
            row['threads'] = max(row['threads'], int(e['n']))
        elif e['task']:
            row['samples'] += 1
            for field in ('priv', 'shared', 'handles'):
                row[field] = max(row[field], int(e[field]))
    # Bound the report even with many service restarts. Counts of FL_THREAD
    # are lower bounds. ZX_INFO_PROCESS_THREADS includes supervisor threads.
    named = [r for r in rows if r['name'] and (r['created'] or r['samples'])]
    top = set()
    for field in ('created', 'priv', 'handles'):
        top.update(id(r) for r in sorted(named, key=lambda r: -r[field])[:5] if r[field])
    for r in named:
        if id(r) not in top and r['name'] not in (
                'foundation', 'installs', 'appspawn', 'render_service', 'useriam',
                'pin_auth_host', 'teecd', 'cadaemon', 'storage_daemon', 'el5_filekey_manager'):
            continue
        line = (f"service resources name={r['name']} pid={r['pid']} thread records={r['created']} "
                f"reused={r['created'] - len(r['tids'])} peak sampled Zircon threads={r['threads'] or 'unknown'}")
        if r['last_live'] is not None:
            line += f" last live t={r['last_live']}"
        if r['samples']:
            line += (f" samples={r['samples']} peak private bytes={r['priv']} "
                     f"peak scaled shared bytes={r['shared']} peak handles={r['handles']}")
        yield line


def memory_samples(log):
    changes = re.findall(r'FL_BRK pid=1 accepted=([01]) bytes=(\d+)\b', log)
    if changes:
        ok = sum(accepted == '1' for accepted, _ in changes)
        yield f'PID 1 brk accepted {ok}/{len(changes)} sampled requests'
    children = re.findall(r'FL_FORK_CHILD pid=(\d+) mappings=(\d+) heap_bytes=(\d+)\b', log)
    if children:
        restored = {pid for pid, _, size in children if int(size)}
        yield f'child PIDs with nonempty restored heap: {len(restored)}'
        yield f'highest observed restored child PID: {max(int(pid) for pid, _, _ in children)}'
    failures = re.findall(r'FL_SVC 220 pid=\d+ a=11 b=0 -> -11\b', log)
    if failures:
        yield f'fork EAGAIN samples: {len(failures)}'
    for marker in ('FL_PROC renderer read own cmdline', 'FL_ASHMEM renderer set nonzero size',
                   'FL_ASHMEM renderer mapped shared VMO'):
        if marker in log:
            yield f'{marker.split(" ", 1)[1]} samples: {log.count(marker)}'
    missing = len(re.findall(r'FL_SVC 214 pid=\d+ [^\n]*? -> -38\b', log))
    if missing:
        yield f'brk ENOSYS samples: {missing}'
    snapshots = re.findall(
        r'FL_SNAPSHOT pid=(\d+) size=(\d+) maps=\d+ shared=\d+ disk_bytes=(\d+)\b', log)
    if snapshots:
        # Repeated forks can map the same disk pages. Never report the sum
        # as a reduction in physical memory.
        sizes = [int(size) for _, size, _ in snapshots]
        disk = sum(int(amount) for _, _, amount in snapshots)
        yield f'fork snapshots: {len(sizes)}, size range {min(sizes)}..{max(sizes)} bytes'
        yield f'cumulative disk bytes excluded from snapshots: {disk}'
    if children:
        yield f'peak restored mappings per child: {max(int(n) for _, n, _ in children)}'
    yield f"reclamation starts: {log.count('memory-pressure: beginning reclamation')}"
    yield f"kernel panic observed: {'ZIRCON KERNEL PANIC' in log}"
    failures = re.findall(r'open path /proc/\d+/oom_score_adj failed', log)
    yield f'oom_score_adj open failures logged: {len(failures)}'


def fork_samples(log):
    """Correlate supervisor events only while each numeric PID is unambiguous."""
    reused = re.findall(r'FL_PID_REUSE parent=\d+ child=(\d+) generation=\d+', log)
    if reused:
        yield f'PID reuse samples: {len(reused)}'
        yield f'PID 1 children reaped: {log.count("FL_WAIT parent=1 child=")}'
        return
    from collections import Counter, defaultdict
    services = {pid: name for name, pid in re.findall(
        r'ServiceStart started info ([\w.-]+)\(pid (\d+) ', log)}
    waits = {(parent, child): int(status) for parent, child, status in re.findall(
        r'FL_WAIT parent=(\d+) child=(\d+) status=(\d+)\b', log)}
    if waits:
        yield f'PID 1 children reaped: {sum(parent == "1" for parent, _ in waits)}'
    restored = set(re.findall(r'FL_FORK_CHILD pid=(\d+) mappings=', log))
    forks = defaultdict(set)
    for parent, child in re.findall(r'FL_FORK_NESTED parent=(\d+) child=(\d+)\b', log):
        forks[parent].add(child)
    for parent, children in forks.items():
        reaped = sum((parent, child) in waits for child in children)
        yield (f'nested fork parent={parent} service={services.get(parent, "unknown")} '
               f'children={len(children)} restored={len(children & restored)} reaped={reaped}')
    failures = Counter(re.findall(r'FL_SNAPSHOT_FAIL parent=(\d+)\b', log))
    for parent, count in failures.items():
        yield f'fork snapshot failures parent={parent} samples={count}'
    # FL_ARGS carries no PID. Permit only complete syscall diagnostics from
    # other processes between the exec and its argument line.
    exits = dict(re.findall(r'FL_EXIT pid=(\d+) code=(-?\d+)\b', log))
    for pid in re.findall(r'FL_EXEC /system/bin/sdc pid=(\d+)\r?\n'
                          r'(?:FL_SVC \d+ pid=(?!\1 )\d+ a=[0-9a-f]+ b=[0-9a-f]+ -> -?\d+\r?\n)*'
                          r'FL_ARGS argc=\d+ argv0=/system/bin/sdc argv1=filecrypt(?:\s|$)', log):
        code = exits.get(pid)
        status = waits.get(('1', pid))
        summary = (f'sdc filecrypt pid={pid} exit={code or "unknown"} '
                   f'init_wait={status if status is not None else "unknown"}')
        if code is not None and status is not None:
            summary += f' matched={status == ((int(code) & 255) << 8)}'
        yield summary


def zircon_samples(log):
    """Summarize supervisor records only. Never replay arbitrary log bodies."""
    from collections import Counter
    counts, dropped, history = Counter(), Counter(), Counter()
    for source, service, level, pid, tid, domain, lost in re.findall(
            r'FL_(HILOG|LOG_HISTORY) service=u:r:([a-z0-9_]{1,64}):s0 level=([DIWEF]) '
            r'pid=(\d+) tid=(\d+) domain=(0x[0-9a-f]{8}) type=\d+ hdr=(?:28|32) dropped=(\d{1,10})\b', log):
        if source == 'LOG_HISTORY':
            history[pid, tid] += 1
            continue
        key = (service, level, domain)
        counts[key] += 1
        dropped[service] += int(lost)
    for (service, level, domain), count in counts.most_common(16):
        yield f'HiLog {service} {level} domain={domain} records={count}'
    for service, lost in dropped.most_common(16):
        if lost:
            yield f'HiLog {service} reported drops={lost}'
    for kind, ms, pid, tid, stage, typ, sig, code, module, off in re.findall(
            r'FL_BBOX kind=([a-z-]{1,24}) seq=\d+ ms=(\d+) pid=(\d+) tid=(\d+) stage=([0-9a-f]+) '
            r'type=([0-9a-f]+) ec=[0-9a-f]+ sig=(\d+) code=([0-9a-f]+) module=([a-zA-Z0-9_.-]{1,64}) '
            r'off=([0-9a-f]+) muted=\d+\b', log):
        line = f'BBox {kind} t={ms}ms pid={pid} tid={tid} stage=0x{stage}'
        if kind == 'unsupported':
            line += f' ioctl=0x{typ} errno={int(code, 16)}'
        elif kind != 'stage':
            line += f' sig={sig} code=0x{code} module={module}+0x{off}'
        yield line
    for (pid, tid), n in history.most_common(16):
        yield f'HiLog history pid={pid} tid={tid} records={n}'


def event_samples(log):
    yield from zircon_samples(log)
    from integrated import child_notifications
    events, waits, received = child_notifications(log)
    if events or received:
        yield (f'init SIGCHLD records={len(events)} matching wait and handler='
               f'{len(events & waits & received)} handler statuses={len(received)}')
    terminated = {(int(pid), int(sig)) for pid, sig in re.findall(
        r'FL_TERMINATE pid=(\d+) signal=(9|15)\b', log)}
    for sig in (9, 15):
        targets = {item for item in terminated if item[1] == sig}
        if targets:
            yield (f'guest signal={sig} exits={len(targets)} PID 1 reaped={len(targets & waits)} '
                   f'also matched signalfd and handler={len(targets & events & waits & received)}')
    for tag in ('EARLY', 'UEVENTD'):
        for fd, groups, rc, pid in re.findall(
                rf'FL_{tag}_NETLINK bind fd=(\d+) groups=([a-f0-9]+) rc=(-?\d+) pid=(\d+)', log):
            yield f'{tag} netlink pid={pid} fd={fd} group1={bool(int(groups, 16) & 1)} rc={rc}'
    for fd, port, groups, rc, pid in re.findall(
            r'FL_UEVENTD_NETLINK inherited fd=(\d+) type=[23] port=(\d+) groups=([a-f0-9]+) read=(-?\d+) pid=(\d+)', log):
        yield f'UEVENTD inherited pid={pid} fd={fd} port={port} group1={bool(int(groups, 16) & 1)} read={rc}'
    samples = re.findall(r'FL_CHECK t=(\d+) pid=(\d+) name=ueventd live=(\d+)', log)
    if samples:
        t, pid, live = samples[-1]
        yield f'ueventd pid={pid} last sample={t}s live={live}'


def notification_samples(log):
    """Count partial fork snapshots and sampled errors, independent of PID reuse."""
    from collections import Counter
    partial = re.findall(r'FL_EPOLL_FORK fd=\d+ restored_targets=(\d+) unsupported_targets=(\d+)\b', log)
    if partial:
        restored = sum(int(x) for x, _ in partial)
        missing = sum(int(y) for _, y in partial)
        yield f'epoll partial snapshots={len(partial)} restored targets={restored} omitted targets={missing}'
    for (nr, rc), count in sorted(Counter(re.findall(
            r'FL_ABORT_EPOLL pid=\d+ tid=\d+ nr=(\d+) epfd=-?\d+ target=-?\d+ rc=(-?\d+) back=\d+\b',
            log)).items()):
        yield f'before abort epoll nr={nr} rc={rc} samples={count}'
    for (size, rc), count in sorted(Counter(re.findall(
            r'FL_ABORT_WRITE pid=\d+ tid=\d+ fd=-?\d+ bytes=(\d+) rc=(-?\d+) back=\d+\b',
            log)).items()):
        yield f'before abort write bytes={size} rc={rc} samples={count}'


def prctl_samples(log):
    """Correlate observations per guest process lifetime, not per numeric PID."""
    from collections import Counter, defaultdict
    operations = defaultdict(set)
    starts = Counter()
    stopped = set()
    attempts = set()
    abort_modules = Counter()
    pattern = re.compile(
        r'FL_FORK_CHILD pid=(?P<child>\d+) mappings='
        r'|FL_BLOCKAWARE pid=(?P<worker>\d+) op=(?P<ba>[0-6]) rc=(?P<barc>-?\d+)\b'
        r'|FL_PRCTL_GAP pid=(?P<gap>\d+) op=(?P<op>[0-9a-f]+)\b'
        r'|FL_PRCTL_VM pid=(?P<vm>\d+) op=(?P<mop>[0-9a-f]+) rc=(?P<mrc>-?\d+)\b'
        r'|FL_JIT_CALL pid=(?P<jit>\d+) sub=(?P<sub>-?\d+) rc=(?P<jrc>-?\d+)\b'
        r'|FL_ABORT_SITE pid=(?P<abort>\d+) tid=\d+ unwind=-?\d+\b'
        r'|FL_TERMINATE pid=(?P<term>\d+) signal=6\b'
        r'|FL_ABORT_FRAME pid=\d+ tid=\d+ #\d+ pc [0-9a-f]{16} (?P<module>[a-zA-Z0-9_.+-]+)\b')
    for event in pattern.finditer(log):
        if event['child']:
            starts[event['child']] += 1
            continue
        if event['module']:
            abort_modules[event['module']] += 1
            continue
        if event['worker']:
            pid = event['worker']
            result = event['barc']
            if event['ba'] == '6' and int(result) >= 0:
                result = 'fd'
            operations[f"BlockAware op={event['ba']} rc={result}"].add((pid, starts[pid]))
            continue
        pid = event['gap'] or event['vm'] or event['jit'] or event['abort'] or event['term']
        task = pid, starts[pid]
        if event['term']:
            stopped.add(task)
        elif event['abort']:
            attempts.add(task)
        elif event['gap']:
            operations['missing op=0x' + event['op']].add(task)
        elif event['vm']:
            operations[f"op=0x{event['mop']} rc={event['mrc']}"].add(task)
        else:
            operations[f"JITFORT sub={event['sub']} rc={event['jrc']}"].add(task)
    if operations:
        yield f'prctl audit self-abort sites={len(attempts)} SIGABRT exits={len(stopped)}'
    for label, tasks in sorted(operations.items()):
        yield f'prctl {label} processes={len(tasks)} SIGABRT exits={len(tasks & stopped)}'
    for module, count in abort_modules.most_common(12):
        yield f'self-abort stack module={module} frames={count}'


def post_pivot_samples(log):
    """Count observed sequences, never associate an untagged parent reply by proximity."""
    from collections import Counter
    pivoted, detached = set(), {}
    gaps, installs, selectors, empty = Counter(), Counter(), Counter(), Counter()
    total = 0
    pattern = re.compile(
        r'FL_(?:FORK_CHILD|LOADED|EXIT|STOP) pid=(?P<reset>\d+)\b'
        r'|FL_SANDBOX_NS nr=(?P<op>41|39) flags=(?P<flags>[0-9a-f]+) rc=0 '
        r'source=none pid=(?P<child>\d+)\b'
        r'|FL_FILTER_INSTALL pid=(?P<owner>\d+) len=(?P<length>\d+) flags=[0-9a-f]+ rc=(?P<rc>-?\d+)\b'
        r'|FL_PRCTL_GAP pid=(?P<task>\d+) op=(?P<selector>[0-9a-f]+)\b'
        r'|FL_ABI_GAP nr=(?P<nr>\d+) pid=(?P<caller>\d+) count=\d+\b')
    for event in pattern.finditer(log):
        if event['reset']:
            pivoted.discard(event['reset'])
            detached.pop(event['reset'], None)
        elif event['op'] == '41':
            pivoted.add(event['child'])
            detached.pop(event['child'], None)
        elif event['op'] == '39':
            pid = event['child']
            if pid in pivoted and int(event['flags'], 16) & 2:
                pivoted.remove(pid)
                detached[pid] = set()
                total += 1
        elif event['owner'] or event['task']:
            seen = detached.get(event['owner'] or event['task'])
            no_program = event['owner'] and not int(event['length'])
            key = (event['rc'], event['selector'], no_program)
            if seen is not None and key not in seen:
                seen.add(key)
                if event['owner']:
                    (empty if no_program else installs)[int(event['rc'])] += 1
                else:
                    selectors[int(event['selector'], 16)] += 1
        else:
            seen = detached.get(event['caller'])
            if seen is not None and event['nr'] not in seen:
                seen.add(event['nr'])
                gaps[int(event['nr'])] += 1
    if total:
        yield f'AppSpawn pivot and old root detach sequences={total}'
        for rc, n in sorted(empty.items()):
            yield f'AppSpawn after detach seccomp empty program rc={rc} sequences={n}/{total}'
        for rc, n in sorted(installs.items()):
            yield f'AppSpawn after detach seccomp install rc={rc} sequences={n}/{total}'
        for op, n in sorted(selectors.items()):
            yield f'AppSpawn after detach missing prctl op=0x{op:x} sequences={n}/{total}'
        for nr, n in sorted(gaps.items()):
            yield f'AppSpawn after detach ENOSYS nr={nr} sequences={n}/{total}'


def startup_samples(log):
    """Report boot timings, policy transitions and service responses."""
    from collections import Counter
    for stage, size, status in re.findall(
            r'FL_RAM_INIT stage=(owners|vmo|fixed) bytes=(\d+) status=(-?\d+)\b', log):
        yield f'RAM initialization stage={stage} bytes={size} zircon_status={status}'
    for (code, scene, caller, user), count in Counter(re.findall(
            r'FL_TOKEN_CALL code=(10|18) scene=([01]) caller=(native|empty|other) '
            r'user=(main|system|other|unknown) samples=\d+\b', log)).items():
        yield f'AccessToken call code={code} scene={scene} caller={caller} user={user} records={count}'
    for (code, scene, kind), count in Counter(re.findall(
            r'FL_TOKEN_REPLY code=(10|20|67) scene=([01]) bytes=\d+ '
            r'class=(hap|empty|nonhap|layout|transport|error|denied|missing|ok) delivery=0 samples=\d+\b',
            log)).items():
        yield f'AccessToken reply code={code} scene={scene} class={kind} records={count}'
    for role, nr, rc, sample in re.findall(
            r'FL_NATIVE_FILE role=(init|service) nr=(\d+) rc=(-?\d+) samples=(\d+)\b', log):
        if role == 'service' or int(rc) < 0:
            yield f'Native registry role={role} nr={nr} rc={rc} sample={sample}'
    for (scene, kind, delivered), count in Counter(re.findall(
            r'FL_TOKEN_REPLY code=18 scene=([01]) bytes=\d+ '
            r'class=(hap|empty|nonhap|layout|transport|error|denied|missing) delivery=(-?\d+) samples=\d+\b', log)).items():
        yield f'HAP lookup scene={scene} class={kind} delivery={delivered} records={count}'
    for (pid, tid, kind, offset), count in Counter(re.findall(
            r'FL_HAP_FRAME pid=(\d+) tid=(\d+) class=(hap|empty|nonhap|layout|transport|error|denied|missing) '
            r'#\d+ pc ([0-9a-f]{1,16}) libappms\.z\.so\b', log)).items():
        yield (f'HAP lookup pid={pid} tid={tid} class={kind} '
               f'libappms VMA offset={int(offset, 16):#x} records={count}')
    # Sub-init also logs its own copy of each delegated wait. Only count PID 1.
    init = r'\[pid=1\]\[Init\]\[INFO\]\[[^]\n]+\]'
    for duration in re.findall(init + r'boot job post-init finish diff (\d+) us', log):
        yield f'init post-init duration={duration} us'
    for duration in re.findall(init + r'Execute command "init_main_user *" took (\d+) ms', log):
        yield f'init main user duration={duration} ms'
    for path, ms in re.findall(init + r'Execute command "wait +(/[^" \n]+)" took (\d+) ms', log):
        if int(ms) >= 1000:
            yield f'init slow wait {path} duration={ms} ms'
    owners = re.findall(r'FL_NVE owner=(\d+) group=(\d+)\b', log)
    if owners or '/dev/nve0' in log:
        uid, gid = owners[-1] if owners else ('unknown', 'unknown')
        timeouts = log.count('wait for file:/dev/nve0 failed')
        failures = log.count('Failed to change owner for /dev/nve0,')
        yield (f'NVE /dev/nve0 owner={uid} group={gid} '
               f'wait failures={timeouts} chown failures={failures}')
    accepted = re.findall(r'FL_POLICY accepted bytes=(\d+)\b', log)
    loaded = re.findall(r'\[pid=1\].*?main, load_policy (success|failed)\.', log)
    checks = re.findall(r'FL_INIT_CONTEXT setcurrent=(-?\d+) dyntransition=(-?\d+)\b', log)
    committed = 'FL_INIT_CONTEXT committed' in log
    if accepted or loaded or checks or committed:
        yield (f'SELinux accepted_bytes={accepted[-1] if accepted else "unknown"} '
               f'init_load={loaded[-1] if loaded else "unknown"}')
        attr, change = checks[-1] if checks else ('unknown', 'unknown')
        yield f'init setcurrent={attr} dyntransition={change} committed={committed}'
    services = dict(re.findall(r'ServiceStart started info ([\w.-]+)\(pid (\d+) ', log))
    spawn = services.get('appspawn')
    if spawn:
        listening = f'FL_LISTEN pid={spawn} AppSpawn epoll' in log
        replies = Counter(re.findall(
            rf'FL_LOG {spawn} [^\n]*?bootevent\.appspawn\.started id:\d+ ret:(-?\d+)\b', log))
        yield (f'AppSpawn pid={spawn} listener={listening} '
               f'parameter timeouts(105)={replies["105"]} acknowledgments(0)={replies["0"]}')
        # PID 1 may process a queued write after the caller has given up.
        # Keep the handler trace separate from the actual client return code.
        order = re.compile(
            rf'FL_LOG {spawn} [^\n]*?bootevent\.appspawn\.started id:(\d+) ret:(105|0)\b|'
            rf'\[pid=1\]\[PARAM\][^\n]*?Handle set param msgId (\d+) pid {spawn} '
            r'key: bootevent\.appspawn\.started(?=FL_|\s|$)')
        expired, delayed = set(), set()
        for match in order.finditer(log):
            request, status, handled = match.groups()
            if status == '105':
                expired.add(request)
            elif status == '0':
                expired.discard(request)
                if request in delayed:
                    delayed.remove(request)
                    yield f'AppSpawn pid={spawn} late acknowledgment id={request}'
            elif handled in expired:
                expired.remove(handled)
                delayed.add(handled)
                yield f'AppSpawn pid={spawn} init handled id={handled} after timeout'
    from collections import Counter
    # A successful accept alone is insufficient to prove a launch.
    attempts = log.count('FL_APPSPAWN accept')
    if attempts:
        yield f'AppSpawn accept records={attempts}'
    for side, nr, rc, sample in re.findall(
            r'FL_APPSPAWN_IO side=([12]) nr=(\d+) rc=(-?\d+) samples=(\d+)\b', log):
        role = 'client' if side == '1' else 'server'
        yield f'AppSpawn {role} nr={nr} rc={rc} sample={sample}'
    for kind, sample, peer, source, target, user, instance in re.findall(
            r'FL_APPSPAWN_REQUEST class=(partial|layout|empty|nonhap|hap|absent) samples=(\d+)\b'
            r'(?: peer=(\d+) source=(foundation|other) target=(scene|launcher|systemui|guide|provision|other)\b'
            r'(?: user=(system|main|other|unknown) instance=(default|other|unknown)\b)?)?', log):
        context = f' peer={peer} source={source} target={target}' if peer else ''
        if user:
            context += f' user={user} instance={instance}'
        yield f'AppSpawn request token class={kind} sample={sample}{context}'
    # Frame PCs are ELF VMA offsets relative to the module load bias.
    # Pair with the source process, never a similarly numbered server sample.
    spawn_frames = {}
    for pid, sample, off in re.findall(
            r'FL_SPAWN_FRAME pid=(\d+) sample=(\d+) #\d+ pc ([0-9a-f]{1,16}) libappms\.z\.so\b', log):
        spawn_frames.setdefault((pid, sample), []).append(hex(int(off, 16)))
    for pid, sample, rc in re.findall(
            r'FL_SPAWN_SITE pid=(\d+) tid=\d+ sample=(\d+) rc=(-?\d+)\b', log):
        offsets = ','.join(spawn_frames.get((pid, sample), [])) or 'unresolved'
        yield f'AppSpawn empty sender pid={pid} sample={sample} unwind={rc} libappms VMA offsets={offsets}'
    for rc, count in Counter(re.findall(r'FL_APPSPAWN_SET_SELF rc=(-?\d+)\b', log)).items():
        yield f'AppSpawn SetSelfTokenID ioctl rc={rc} records={count}'
    yield from post_pivot_samples(log)
    yield from prctl_samples(log)
    yield from notification_samples(log)
    namespace_calls = Counter(re.findall(
        r'FL_SANDBOX_NS nr=(97|40|41|49|51|39) flags=([0-9a-f]{1,16}) rc=(-?\d+)\b'
        r'(?: source=(bundle|appdata|storage|image|virtual|other|none)\b)?', log))
    for (nr, flags, rc, source), count in namespace_calls.items():
        call = {'97': 'unshare', '40': 'mount', '41': 'pivot_root', '49': 'chdir',
                '51': 'chroot', '39': 'umount2'}[nr]
        detail = f' source={source}' if source and source != 'none' else ''
        yield f'AppSpawn {call} flags=0x{flags} rc={rc}{detail} records={count}'
    for result, sample in re.findall(r'FL_APPSPAWN_RESULT result=(-?\d+) samples=(\d+)\b', log):
        # startup_appspawn/util/include/appspawn_utils.h, snapshot 751538e4.
        label = {'218103822': ' APPSPAWN_ACCESS_TOKEN_INVALID',
                 '218103819': ' APPSPAWN_SPAWN_TIMEOUT',
                 '218103816': ' APPSPAWN_SANDBOX_MOUNT_FAIL'}.get(result, '')
        yield f'AppSpawn application reply result={result}{label} sample={sample}'
    for count, mask, sample in re.findall(
            r'FL_APPSPAWN_RIGHTS count=(\d+) types=(\d+) samples=(\d+)\b', log):
        kinds = ('pipe', 'socket', 'ashmem', 'dma', 'eventfd', 'other')
        if 0 < int(mask) < 64 and 0 < int(count) <= 253:
            names = ','.join(k for i, k in enumerate(kinds) if int(mask) & (1 << i))
            yield f'AppSpawn SCM_RIGHTS count={count} types={names} sample={sample}'
    for pid in re.findall(r'FL_EXEC /system/bin/sdc pid=(\d+)\b', log):
        # FL_QUERY is capped at 16 samples. Binder replies carry an operation
        # code but no SA ID, so count them separately from SA 5002 requests.
        queries = re.findall(rf'FL_QUERY pid={pid} id=5002 size=\d+', log)
        if not queries:
            continue
        yield f'sdc pid={pid} SA 5002 query samples={len(queries)}'
        samgr = services.get('samgr')
        if samgr:
            replies = re.findall(
                rf'FL_BINDER reply pid={pid} from={samgr} bytes=(\d+) value=(-?\d+) code=c\b', log)
            for (size, value), count in Counter(replies).items():
                detail = f'int32={value}' if size == '4' else f'bytes={size}'
                yield f'samgr replies to sdc pid={pid} code=0xc {detail} samples={count}'
    for err, count in Counter(re.findall(
            r'StorageDaemon: \[InitGlobalUserKeys:\d+\][^\n]*?<<< EXIT FAILED <<< [^\n]*?err=(-?\d+)\b',
            log)).items():
        yield f'InitGlobalUserKeys failed err={err} samples={count}'


def storage_samples(log):
    """Report observed replies, without inferring account readiness from status codes."""
    from collections import Counter
    services = dict(re.findall(r'ServiceStart started info ([\w.-]+)\(pid (\d+) ', log))
    for caller, server, code in (('storage_manager', 'storage_daemon', '8'),
                                 ('accountmgr', 'storage_manager', '1')):
        if caller not in services or server not in services:
            continue
        replies = re.findall(
            rf'FL_BINDER reply pid={services[caller]} from={services[server]} '
            rf'bytes=4 value=(-?\d+) code={code}\b', log)
        if replies:
            summary = ', '.join(f'{rc} x{n}' for rc, n in sorted(Counter(replies).items()))
            yield f'{server} replies to {caller} code {code}: {summary}'
    for (tree, rc), n in sorted(Counter(re.findall(
            r'FL_STORAGE mkdir tree=(data|mnt|storage|other) rc=(-?\d+)\b', log)).items()):
        yield f'storage_daemon mkdir /{tree} rc={rc}, samples={n}'
    for (parent, tree, depth), n in sorted(Counter(re.findall(
            r'FL_STORAGE_PARENT missing=([a-z0-9_/]+) tree=(\d+) depth=(\d+) sample=\d+\b', log)).items()):
        yield f'storage_daemon missing parent {parent} tree={tree} depth={depth}, samples={n}'
    if 'accountmgr' in services:
        # FL_SA can describe the same transaction. Count FL_QUERY only.
        queries = re.findall(rf"FL_QUERY pid={services['accountmgr']} id=3510 size=\d+", log)
        if queries:
            yield f'accountmgr queries for HUKS SA 3510, samples={len(queries)}'
    for op, n in sorted(Counter(re.findall(
            r'StorageDaemon: \[(MountDir|SetQuotaPrjId):\d+\][^\n]*?<<< EXIT FAILED', log)).items()):
        yield f'storage_daemon {op} failures, samples={n}'
    for (cmd, rc), n in sorted(Counter(re.findall(
            r'FL_PROJECT cmd=(801c581f|401c5820) rc=(-?\d+)\b', log)).items()):
        op = 'FSGETXATTR' if cmd == '801c581f' else 'FSSETXATTR'
        yield f'storage_daemon {op} rc={rc}, samples={n}'
    for (flags, rc), n in sorted(Counter(re.findall(
            r'FL_STORAGE mount flags=([a-f0-9]+) rc=(-?\d+)\b', log)).items()):
        yield f'storage_daemon mount flags=0x{flags} rc={rc}, samples={n}'
    if 'foundation' in services and 'accountmgr' in services:
        replies = re.findall(
            rf"FL_BINDER reply pid={services['accountmgr']} from={services['foundation']} "
            r'bytes=(\d+) value=(-?\d+) code=([0-9a-f]+)\b', log)
        for (size, value, code), n in Counter(replies).items():
            detail = f'int32={value}' if size == '4' else f'bytes={size}'
            yield f'foundation replies to accountmgr code 0x{code} {detail}, samples={n}'
        for valid, status, delivery in re.findall(
                rf"FL_CREATE_USER_RESULT pid={services['accountmgr']} from={services['foundation']} "
                r'valid=([01]) status=(-?\d+) delivery=(-?\d+)\b', log):
            result = status if valid == '1' else 'unknown'
            yield f'CreateNewUser receipt status={result} delivery={delivery}'
        for (code, objects, rc), n in Counter(re.findall(
                rf"FL_ACCOUNT_REPLY pid={services['accountmgr']} from={services['foundation']} "
                r'code=([0-9a-f]+) bytes=\d+ objects=(\d+) rc=(-?\d+)\b', log)).items():
            yield f'Binder return code 0x{code} objects={objects} delivery={rc}, samples={n}'


def binder_samples(log):
    """Count arrival at the receiver before buffer allocation or service dispatch."""
    from collections import Counter
    names = {}
    counts = Counter()
    for event in re.finditer(
            r'ServiceStart started info ([\w.-]+)\(pid (\d+) |'
            r'FL_BINDER_LARGE receiver=(\d+) from=(\d+) bytes=(\d+)\b|'
            r'FL_BINDER_LIMIT pid=(\d+) bytes=(\d+) offsets=(\d+)\b', log):
        name, pid, dst, src, size, rejected, payload, offsets = event.groups()
        if name:
            names[pid] = name
        elif dst:
            counts[f'Binder receive path {names.get(src, src)} -> {names.get(dst, dst)} '
                   f'bytes={size}'] += 1
        else:
            counts[f'Binder over limit {names.get(rejected, rejected)} '
                   f'bytes={payload} offsets={offsets}'] += 1
    for label, n in counts.items():
        yield f'{label} samples={n}'
    # Owner IDs are allocated independently of guest process IDs.
    peaks = {}
    for owner, used, capacity, rc in re.findall(
            r'FL_BINDER_IMPORT owner=(\d+) count=(\d+) capacity=(\d+) rc=(-?\d+)\b', log):
        if int(rc):
            yield f'Binder import failure owner={owner} count={used} rc={rc}'
        elif int(capacity) >= 1024:
            peaks[owner] = max(peaks.get(owner, (0, 0)), (int(used), int(capacity)))
    for owner, (used, capacity) in peaks.items():
        yield f'Binder imports owner={owner} observed>={used} capacity={capacity}'
    for pid, size, live, capacity in re.findall(
            r'FL_BINDER_FULL pid=(\d+) bytes=(\d+) live=(\d+) capacity=(\d+)\b', log):
        yield f'Binder mapping full pid={pid} bytes={size} live={live} capacity={capacity}'
    # Request ID is carried by the Binder thread's callback-depth slot.
    # Report the reply independently of SAMGR's own insertion trace.
    services = dict(re.findall(r'ServiceStart started info ([\w.-]+)\(pid (\d+) ', log))
    client, manager = services.get('foundation'), services.get('samgr')
    if client and manager:
        for sid, status, delivery in re.findall(
                rf'FL_SA_RESULT pid={client} from={manager} id=(401|4606|4607) '
                r'status=(-?\d+) delivery=(-?\d+)\b', registration_window(log, client, manager)):
            yield f'foundation SA {sid} registration reply={status} delivery={delivery}'


def registration_window(log, client, manager):
    """Only attribute registrations to the latest pair of service lifetimes."""
    if client == manager or not client.isdigit() or not manager.isdigit():
        return ''
    starts = [log.rfind(f'ServiceStart started info {name}(pid {pid} ')
              for name, pid in [('foundation', client), ('samgr', manager)]]
    if min(starts) < 0:
        return ''
    start = max(starts) + 1
    end = re.compile(rf'(?:FL_(?:STOP|EXIT|TERMINATE) pid=|FL_PID_REUSE parent=\d+ child=|ServiceStart started info [\w.-]+\(pid )'
                     rf'(?:{client}|{manager})\b').search(log, start)
    return log[start:end.start() if end else None]


def service_pairs(log, left, right):
    """Yield non-overlapping intervals while both service endpoints are alive."""
    current = {}
    events = re.compile(r'ServiceStart started info ([\w.-]+)\(pid (\d+) '
                        r'|FL_(?:STOP|EXIT|TERMINATE) pid=(\d+)\b'
                        r'|FL_PID_REUSE parent=\d+ child=(\d+)\b')
    for event in events.finditer(log):
        role, started, ended, reused = event.groups()
        pid = started or ended or reused
        if pid not in current.values() and role not in (left, right):
            continue
        if len(current) == 2:
            yield current[left], current[right], log[start:event.start()]
        current = {name: value for name, value in current.items() if value != pid}
        if role in (left, right):
            current[role] = pid
        start = event.end()
    if len(current) == 2:
        yield current[left], current[right], log[start:]


def registration_states(window, client, manager):
    """Associate only transaction-specific replies with publication attempts."""
    from collections import Counter
    pending, seen, accepted, replies = Counter(), set(), set(), {}
    for m in re.finditer(
            rf'FL_SA pid={client} op=3 id=(\d+)\b|'
            rf'FL_SA_RESULT pid={client} from={manager} id=(\d+) '
            r'status=(-?\d+) delivery=(-?\d+)\b', window):
        request, sid, status, delivery = m.groups()
        if request:
            pending[request] += 1
            continue
        seen.add(sid)
        if not pending[sid]:
            continue
        pending[sid] -= 1
        replies[sid] = (status, delivery)
        if status == delivery == '0':
            accepted.add(sid)
    return pending, seen, accepted, replies


def foundation_profile(log, read):
    """Compare this image's auto-start list with keyed SAMGR replies per lifetime."""
    import json
    data = read('/system/profile/foundation.json')
    if data is None:
        yield 'foundation profile unavailable'
        return
    try:
        rows = json.loads(data)['systemability']
        if not isinstance(rows, list) or not rows:
            raise ValueError
        expected, deferred = {}, set()
        for row in rows:
            if (type(row['name']) is not int or row['name'] <= 0 or
                    type(row['run-on-create']) is not bool or
                    not isinstance(row['libpath'], str) or
                    not re.fullmatch(r'[\w.-]{1,128}', row['libpath'])):
                raise ValueError
            sid = str(row['name'])
            if sid in expected or sid in deferred:
                raise ValueError
            if row['run-on-create']:
                expected[sid] = row['libpath']
            else:
                deferred.add(sid)
    except (ValueError, TypeError, KeyError):
        yield 'foundation profile invalid'
        return
    yield f'foundation profile auto-start={len(expected)} deferred={len(deferred)}'
    for i, (pid, manager, window) in enumerate(service_pairs(log, 'foundation', 'samgr'), 1):
        pending, seen, accepted, replies = registration_states(window, pid, manager)
        prefix = f'foundation interval={i} pid={pid}'
        confirmed = sorted(expected.keys() & accepted, key=int)
        yield (f'{prefix} auto-start accepted={len(confirmed)}/{len(expected)} '
               f'ids={",".join(confirmed) or "none"}')
        for sid in sorted(expected.keys() - accepted, key=int):
            if pending[sid]:
                result = 'no matching reply observed'
            elif sid in replies:
                status, delivery = replies[sid]
                result = f'reply status={status} delivery={delivery}'
            elif sid in seen:
                result = 'reply without matching request'
            else:
                result = 'no publication request observed'
            yield f'{prefix} SA {sid} {expected[sid]} {result}'
        # A reply to SetSessionManagerService is void. Only a subsequent
        # SAMGR acceptance establishes that WMS actually published.
        for event in re.finditer(
                rf'FL_AMS_CALL pid={pid} from=(\d+) code=(46|1048) delivery=(-?\d+)\b|'
                rf'FL_AMS_REPLY pid=(\d+) from={pid} code=(46|1048) delivery=(-?\d+) '
                r'valid=([01]) status=(-?\d+)\b', window):
            caller, code, delivery, peer, reply, rc, valid, status = event.groups()
            method = 'StartUser' if (code or reply) == '46' else 'SetSessionManagerService'
            label = 'call' if code else 'reply'
            detail = f' status={status}' if reply == '46' and valid == '1' else ''
            yield (f'{prefix} AMS {method} {label} peer={caller or peer} '
                   f'delivery={delivery or rc}{detail}')
        # A package opened by BMS during installation is not a spawn request.
        # These records are sampled and cannot establish launch success.
        targets = re.findall(
            rf'FL_APPSPAWN_REQUEST class=hap samples=\d+ peer={pid} source=foundation '
            r'target=(scene|launcher|systemui|guide|provision|other)\b', window)
        yield (f'{prefix} sampled HAP requests={len(targets)} '
               f'scene={targets.count("scene")} launcher={targets.count("launcher")} '
               f'guide={targets.count("guide")} provision={targets.count("provision")} '
               f'systemui={targets.count("systemui")}')


def foundation_history(log):
    for n, (f, manager, window) in enumerate(service_pairs(log, 'foundation', 'samgr'), 1):
        _, _, accepted, _ = registration_states(window, f, manager)
        ids = ','.join(sorted(accepted & {'401', '4606', '4607'})) or 'none'
        yield f'foundation interval={n} pid={f} samgr={manager} confirmed registrations={ids}'
        for attach in re.finditer(
                rf'FL_WORKSPACE_ATTACH pid={f} uid=5523 gid=1000 dirs=(\d+) files=(\d+) '
                r'nonempty=(\d+) rc=(-?\d+)\b', window):
            dirs, files, nonempty, rc = attach.groups()
            yield (f'foundation workspace interval={n} pid={f} dirs={dirs} files={files} '
                   f'nonempty={nonempty} rc={rc}')
            if rc != '0':
                continue
            first = {}
            for m in re.finditer(
                    r'FL_BMS_IO role=((?:bmsdb|bundleResource)\.db(?:-wal|-shm)?) '
                    r'nr=(48|79|56|67|222) error=(-?\d+) samples=\d+\b', window[attach.end():]):
                role, nr, error = m.groups()
                first.setdefault(role, {}).setdefault(nr, error)
            for role, results in first.items():
                fields = ' '.join(f'{op}={results[nr]}' for nr, op in
                                  [('48', 'access'), ('79', 'stat'), ('56', 'open'),
                                   ('67', 'pread'), ('222', 'mmap')] if nr in results)
                yield f'foundation first sampled I/O interval={n} {role} {fields}'


def account_window(log):
    for n, (f, a, window) in enumerate(service_pairs(log, 'foundation', 'accountmgr'), 1):
        for line in account_interval(window, f, a):
            yield line if n == 1 else f'interval={n} foundation={f} accountmgr={a} {line}'


def account_interval(log, f, a):
    start = re.search(rf'FL_ACCOUNT_CALL pid={f} from={a} code=0\b', log)
    if not start:
        return
    tail = log[start.end():]
    reply = re.search(rf'FL_BINDER reply pid={a} from={f} bytes=4 value=(-?\d+) code=0\b', tail)
    repeated = re.search(rf'FL_ACCOUNT_CALL pid={f} from={a} code=0\b', tail)
    if not reply or (repeated and repeated.start() < reply.start()):
        yield 'first account code 0 interval unresolved'
        return
    window = tail[:reply.start()]
    # Cumulative sampling counts cannot be subtracted across two boundaries.
    # Report only which codes have at least one record inside the interval.
    codes = sorted({int(code, 16) for code in re.findall(
        r'FL_INSTALL_CALL code=([0-9a-f]+) scene=[01] samples=\d+', window)})
    seen = ', '.join(f'0x{code:x}' for code in codes) or 'none observed'
    from bms_dictionary import bms_code
    yield f'first account code 0 reply={bms_code(reply[1])}, sampled installer request codes: {seen}'
    for role in ('bmsdb.db', 'bmsdb.db-wal', 'bundle_user_info.json'):
        pattern = rf'FL_BMS_IO role={re.escape(role)} nr=(64|68|82|83) error=(-?\d+) samples=\d+'
        ops = re.findall(pattern, window)
        if ops:
            labels = sorted({f'{nr} error={err}' for nr, err in ops})
            yield f'first account code 0 {role} sampled syscall results: {", ".join(labels)}'


def service_exits(log):
    """Associate an exit with the current service instance only; PCs are VMA offsets."""
    services, traces = {}, {}
    events = (r'ServiceStart started info (render_service|foundation)\(pid (\d+) '
              r'|FL_PID_REUSE parent=\d+ child=(\d+) '
              r'|FL_SERVICE_FRAME pid=(\d+) tid=(\d+) #\d+ pc ([0-9a-f]+) (\S+)'
              r'|FL_EXIT pid=(\d+) code=(-?\d+)\b')
    for match in re.finditer(events, log):
        name, pid, reuse, traced, tid, offset, module, ended, code = match.groups()
        if reuse or pid:
            services.pop(reuse or pid, None)
            traces.pop(reuse or pid, None)
            if pid:
                services[pid] = name
        elif traced:
            frames = traces.setdefault(traced, [])
            if len(frames) < 10:
                frames.append(f'{tid}/{module}+0x{int(offset, 16):x}')
        elif ended in services:
            frames = ', '.join(traces.pop(ended, [])) or 'unavailable'
            yield f'Service exit {services.pop(ended)} pid={ended} code={code} frames={frames}'


def service_stops(log):
    """Keep interleaved SA hosts separate, including PID reuse; PCs are VMA offsets."""
    services = {}
    frames = {}
    events = (r'ServiceStart started info ([\w.-]+)\(pid (\d+) uid \d+\)'
              r'|FL_TRACE pid=(\d+) #(\d+) (?:unknown|pc ([0-9a-f]+) ([^\s]+))'
              r'|FL_STOP pid=(\d+) reason=(\d+)')
    for match in re.finditer(events, log):
        name, pid, traced, index, offset, module, stopped, reason = match.groups()
        if pid:
            services[pid] = name
            frames.pop(pid, None)
        elif traced:
            if int(index) == 0:
                frames.pop(traced, None)
            if module and len(frames.get(traced, [])) < 3:
                frames.setdefault(traced, []).append(f'{module}+{int(offset, 16):#x}')
        else:
            trace = ', '.join(frames.pop(stopped, [])) or 'unavailable'
            service = services.pop(stopped, 'unknown')
            yield f'Guest stop service={service} pid={stopped} reason={reason} frames={trace}'


def usb_samples(log):
    """Compare the same USB service instance with its native directory traffic."""
    ids = set(re.findall(r'ServiceStart started info usb_host\(pid (\d+) uid 3023\)', log))
    if len(ids) != 1:
        yield f'USB host service instances={len(ids)}, attribution unavailable'
        return
    pid = ids.pop()
    checks = re.findall(rf'FL_CHECK t=(\d+) pid={pid} name=hdf_devhost live=([01])\b', log)
    stopped = bool(re.search(rf'FL_STOP pid={pid}\b', log))
    if checks:
        yield f'USB host pid={pid} last sample={checks[-1][0]}s live={checks[-1][1]} fault={stopped}'
    opens = re.findall(rf'FL_DEVICE pid={pid}(?: tid=\d+)? path=/sys/bus/usb/devices rc=(-?\d+)\b', log)
    reads = re.findall(rf'FL_USB_VIEW pid={pid} node=0 op=4 rc=0 bytes=(\d+)\b', log)
    yield f'USB sysfs open results={opens} getdents bytes={reads}'
    binds = usb_netlink(log, pid)
    rejected = len(re.findall(rf'FL_SVC 198 pid={pid} a=10 b=2 -> -97\b', log))
    yield f'USB netlink group 1 binds (fd, rc)={binds} unsupported datagram sockets={rejected}'
    created = bool(re.search(r'FL_USB_VIEW pid=\d+ node=3 op=1 rc=0\b', log))
    failures = len(re.findall(r"Create directory '/config/usb_gadget/g1' failed, err=30\b", log))
    yield f'USB gadget native creation={created} read-only errors={failures}'
    unsupported = sorted(set(re.findall(
        r"Create directory '/config/usb_gadget/g1/functions/([a-zA-Z0-9_.]+)' failed, err=30\b", log)))
    if unsupported:
        yield f'USB functions with read-only errors={unsupported}'


def signing_samples(log):
    """Distinguish opening a device, publishing an SA and successful operation."""
    from collections import Counter
    names = {'40106b10': 'activate_keyring_cert', '40106b11': 'deactivate_keyring_cert',
             '40406b01': 'add_cert_chain', '40406b02': 'remove_cert_chain'}
    results = Counter(re.findall(r'FL_SIGN_DEVICE ioctl=([0-9a-f]+) rc=(-?\d+)\b', log))
    for (cmd, rc), n in results.items():
        yield f'code_sign {names.get(cmd, "unknown")} ioctl=0x{cmd} rc={rc} samples={n}'
    # No transaction IDs. Attribute results only for complete, uniform command
    # batches. Neither a DER match nor an SELinux decision activates a key.
    requests = re.findall(
        r'FL_CERT_ABI cmd=([0-9a-f]+) bytes=\d+ afu=\d+ local=\d+ type=(\d+) '
        r'depth=(\d+) cbg_g2=([01]) policy=(-?\d+)\b', log)
    totals = Counter(row[0] for row in requests)
    for (cmd, kind, depth, match, policy), n in Counter(requests).items():
        batch = [(rc, count) for (op, rc), count in results.items() if op == cmd]
        rc = batch[0][0] if len(batch) == 1 and batch[0][1] == totals[cmd] else 'unknown'
        yield (f'certificate ABI cmd=0x{cmd} type={kind} depth={depth} cbg_g2={match} '
               f'policy={policy} ioctl_rc={rc} samples={n}')
    for rc, n in Counter(re.findall(r'FL_CERT_PARSE (?:native|cmd=[0-9a-f]+ bytes=\d+) rc=(-?\d+)\b', log)).items():
        yield f'native X.509 parse rc={rc} samples={n}'
    started = dict(re.findall(r'ServiceStart started info ([\w.-]+)\(pid (\d+) ', log))
    for service, sid in (('local_code_sign', 3507), ('huks_service', 3510)):
        if service in started:
            published = re.findall(rf'Publish SA:{sid} result:(-?\d+)\b', log)
            yield f'{service} SA {sid} publication results={published}'
    if 'key_enable' in started and 'local_code_sign' in started:
        client, provider = started['key_enable'], started['local_code_sign']
        replies = re.findall(rf'FL_BINDER reply pid={client} from={provider} '
                             r'bytes=4 value=(-?\d+) code=1\b', log)
        if replies:
            yield f'local_code_sign replies to key_enable code 1 int32={replies}'


def volume_samples(log):
    # A slot index is a high-water mark and may include holes.
    peaks = {}
    for pid, slots, limit, rc in re.findall(
            r'FL_WORKSPACE pid=(\d+) slots=(\d+) limit=(\d+) rc=(-?\d+)\b', log):
        key = (pid, limit, rc)
        peaks[key] = max(peaks.get(key, 0), int(slots))
    for (pid, limit, rc), slots in peaks.items():
        yield f'workspace pid={pid} highest sampled slots={slots} limit={limit} rc={rc}'
    requests = {}
    for cmd, result in re.findall(r'FL_INSTALL_IOCTL cmd=([0-9a-f]+) rc=(-?\d+)\b', log):
        key = (cmd, result)
        requests[key] = requests.get(key, 0) + 1
    for (cmd, result), count in requests.items():
        yield f'installs ioctl 0x{cmd} rc={result} samples={count}'
    if 'FL_SIGN_HOOKS ready=1' in log:
        yield 'native code signing callbacks registered'
    # Attribute a failure only to the process that ran the original client.
    for launch in re.finditer(r'FL_EXEC /system/bin/key_enable pid=(\d+)\b', log):
        pid = launch[1]
        for device, result in re.findall(
                rf'FL_DEVICE pid={pid}(?: tid=\d+)? path=(/proc/keys|/dev/code_sign) rc=(-?\d+)\b',
                log[launch.end():]):
            yield f'key_enable pid={pid} open {device} rc={result}'
        for status in re.findall(rf'FL_EXIT pid={pid} code=(-?\d+)\b', log[launch.end():]):
            yield f'key_enable pid={pid} exit={status}'
    for status in re.findall(r'FL_EXT4 op=policy-enforce rc=(-?\d+)\b', log):
        yield f'native require_signatures write and readback rc={status}'
    for op, rc in re.findall(r'FL_EXT4 op=(sign-policy|dev-verity-root) rc=(-?\d+)\b', log):
        yield f'native {op} rc={rc}'
    rejected = log.count('code_sign_verify_certchain: cert subject and issuer verify failed')
    if rejected:
        yield f'native certificate subject/issuer mismatch samples={rejected}'
    if 'fs-verity keyring is empty, rejecting signed file!' in log:
        yield 'kernel rejected signed file with empty fs-verity keyring'
    from collections import Counter
    for (version, flags, block, rc), count in Counter(re.findall(
            r'FL_SIGN_NATIVE version=(\d+) flags=(\d+) block=(\d+) rc=(-?\d+)\b', log)).items():
        suffix = f' samples={count}' if count > 1 else ''
        yield f'native code signing version={version} flags={flags} block={block} rc={rc}{suffix}'
    operations = {'1': 'create', '2': 'write', '3': 'read', '4': 'fsync', '5': 'getattr',
                  '6': 'unlink', '27': 'statfs'}
    for op, obj, offset, size, rc, count in re.findall(
            r'FL_VOLUME_IO op=(\d+) object=(\d+) offset=(\d+) bytes=(\d+) rc=(-\d+) samples=(\d+)\b', log):
        if op in operations:
            yield (f'ext4 {operations[op]} object={obj} offset={offset} bytes={size} '
                   f'rc={rc} failure sample={count}')
    for op, kind, rc, count in re.findall(
            r'FL_INSTALL_LABEL op=([0-4]) kind=(\d+) rc=(-?\d+) samples=(\d+)\b', log):
        action = ('create', 'read', 'owner check', 'relabel policy', 'write')[int(op)]
        yield f'installer label {action} kind={kind} rc={rc} sample={count}'
    for stage, same, count in re.findall(
            r'FL_RELABEL denied=(setup|source|target|fowner|relabelfrom|relabelto|validatetrans|filesystem|associate) '
            r'same=([01]) sample=(\d+)\b', log):
        yield f'workspace relabel denied={stage} same_sid={same} sample={count}'
    # Registry counters are emitted at powers of two. Store and unlink
    # errors share one counter, so keep them separate from successful I/O.
    high = {}
    for op, rc, count in re.findall(
            r'FL_VOLUME (commit|materialize|oversize|defer|store|unlink|stage) rc=(-?\d+) samples=(\d+)\b', log):
        key = 'errors' if op in ('store', 'unlink') else op
        high[key] = max(high.get(key, 0), int(count))
    for key, count in high.items():
        yield f'ext4 registry {key} observed>={count}'
    nodes = {}
    for source, band, kind, provider, stage in re.findall(
            r'FL_INSTALL_NODE source=(public|workspace|detached|other) '
            r'band=(empty|small|medium|large|huge) type=(\d+) provider=([01]) n=\d+(?: stage=(-?\d+))?', log):
        key = (source, band, kind, provider, stage)
        nodes[key] = nodes.get(key, 0) + 1
    for (source, band, kind, provider, stage), count in nodes.items():
        suffix = f" stage={stage}" if stage else ""
        yield f'installs node {source} {band} type={kind} provider={provider}{suffix} samples={count}'


def provider_signing(log):
    """Match a live flag read, kernel call and returned status once per attempt."""
    pending = {}
    counts = {}
    events = (r'FL_INSTALL_IOCTL cmd=(80086601|408066c8) rc=(-?\d+) object=([1-9]\d*) provider=([01])\b'
              r'|FL_SIGN_NATIVE version=\d+ flags=\d+ block=\d+ rc=(-?\d+) object=([1-9]\d*)\b')
    for cmd, rc, obj, marked, native, target in re.findall(events, log):
        if target:
            if target in pending:
                # Two kernel calls without an intervening reply are ambiguous.
                if pending[target] is None:
                    pending[target] = native
                else:
                    del pending[target]
            continue
        previous = pending.pop(obj, None)
        if marked != '1':
            continue
        if cmd == '80086601' and rc == '0':
            pending[obj] = None
        elif cmd == '408066c8' and previous == rc:
            counts[obj, rc] = counts.get((obj, rc), 0) + 1
    for (obj, rc), n in counts.items():
        yield f'Animatronix object={obj} GETFLAGS=0 native and guest signing rc={rc} attempts={n}'


def provider_samples(log):
    """Only marked provider replies are attributable to the dependency."""
    yield from provider_signing(log)
    for code, size, status, delivery in re.findall(
            r'FL_PROVIDER_REPLY code=([0-9a-f]+) bytes=(\d+) status=(-?\d+) delivery=(-?\d+)\b',
            log):
        detail = f'status={status}' if size == '4' and delivery == '0' else (
            f'bytes={size} delivery={delivery}')
        yield f'Animatronix reply 0x{code} {detail}'
    results = {}
    for mask, rc in re.findall(
            r'FL_INSTALL_STATX sample=\d+ flags=[0-9a-f]+ mask=([0-9a-f]+) rc=(-?\d+)\b', log):
        key = (mask, rc)
        results[key] = results.get(key, 0) + 1
    for (mask, rc), count in results.items():
        yield f'installs statx mask=0x{mask} rc={rc} samples={count}'


def installer_windows(log):
    """Group replies observed during creation. Concurrent work can overlap."""
    active = {}
    pattern = (r'FL_INSTALL_(?:BEGIN seq=(\d+)\b|'
               r'TOTAL seq=(\d+) code=([0-9a-f]+) (n=\d+ nonzero=\d+ failed=\d+ '
               r'scene=\d+ launcher=\d+ b0=\d+ b1=\d+)\b|'
               r'END seq=(\d+) (sent=[01] reverse=\d+ nested=\d+ unknown=\d+)\b)')
    for start, seq, code, values, end, summary in re.findall(pattern, log):
        if start:
            active[start] = []
        elif seq in active:
            active[seq].append(f'installer interval {seq} replies 0x{code} {values}')
        elif end in active:
            yield from active.pop(end)
            yield f'installer interval {end} {summary}'
    for seq in active:
        yield f'installer interval {seq} incomplete'


def bms_sites(log):
    frames = {}
    for pid, sample, name in re.findall(
            r'FL_BMS_FRAME pid=(\d+) sample=(\d+) #\d+ pc [0-9a-f]+ ([\w.-]+)', log):
        modules = frames.setdefault((pid, sample), [])
        if name not in modules:
            modules.append(name)
    for pid, sample, rc, topic in re.findall(
            r'FL_BMS_SITE pid=(\d+) tid=\d+ sample=(\d+) rc=(-?\d+) topic=([.\w -]+)', log):
        names = ', '.join(frames.get((pid, sample), [])) or 'unresolved'
        yield f'BMS log site pid={pid} topic={topic} unwind={rc} modules={names}'


# OpenHarmony appexecfwk_errors.h. Only INSTALLD values reserve a group
# of 200 codes per operation. Preserve the spelling of the upstream enum.
def install_error(value):
    names = {
        8521220: 'ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST',
        8522711: 'ERR_APPEXECFWK_INSTALL_FAILED_CHECK_BIN_FILE_FAILED',
        8522712: 'ERR_APPEXECFWK_INSTALL_FAILED_ACCESS_BIN_FILE',
        8522713: 'ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION',
        8521801: 'ERR_BUNDLE_MANAGER_CODE_SIGNATURE_REMOVE_FILE_FAILED',
        8522351: 'ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FILE_PATH_INVALID',
        8522362: 'ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FSVREITY_NOT_SUPPORTED',
    }
    if value in names:
        return names[value]
    operation, error = divmod(value - 10027008, 200)
    # OpenHarmony appexecfwk_errors.h reserves 200 values per operation.
    # Leave numeric gaps unnamed, including offsets missing from that header.
    symbol = {
        1: 'PARAM_ERROR',
        2: 'GET_PROXY_ERROR',
        3: 'CREATE_DIR_FAILED',
        4: 'REMOVE_DIR_FAILED',
        5: 'EXTRACT_FILES_FAILED',
        6: 'RNAME_DIR_FAILED',
        7: 'CLEAN_DIR_FAILED',
        8: 'MOVE_FILE_FAILED',
        9: 'COPY_FILE_FAILED',
        10: 'MKDIR_FAILED',
        11: 'PERMISSION_DENIED',
        12: 'SET_SELINUX_LABEL_FAILED',
        16: 'GENERATE_KEY_FAILED',
        17: 'DELETE_KEY_FAILED',
        22: 'EXTRACT_FAILED',
        23: 'RESTORECON_PATH_FAILED',
        24: 'CHANGE_FILE_STAT_FAILED',
        25: 'COPY_DIR_FAILED',
        26: 'STOP_SET_SELINUX_LABEL_FAILED',
        27: 'CHMOD_FAILED',
    }.get(operation)
    if not symbol:
        return ''
    return 'ERR_APPEXECFWK_INSTALLD_' + symbol + (f' errno={error}' if error else '')


def tee_samples(log):
    """A successful ioctl alone does not prove authentication."""
    for pid, ioctl, cmd, rc, result in sorted(set(re.findall(
            r'FL_PIN_SIM pid=(\d+) ioctl=([0-9a-f]+) cmd=(\d+) types=[0-9a-f]+ rc=(-?\d+) result=([0-9a-f]+)\b', log))):
        yield f'PIN simulator pid={pid} ioctl=0x{ioctl} command={cmd} rc={rc} result=0x{result}'
    for pid, nr, op, rc in sorted(set(re.findall(
            r'FL_FBEX_KEYS pid=(\d+) nr=(\d+) op=(\d+) len=\d+ rc=(-?\d+)\b', log))):
        yield f'FBEX keyring pid={pid} syscall={nr} op={op} rc={rc}'
    for kind, pid, other, code, rc in sorted(set(re.findall(
            r'FL_PIN_(CALL|REPLY) pid=(\d+) from=(\d+) code=([0-9a-f]+) bytes=\d+ objects=\d+ delivery=(-?\d+)\b', log))):
        yield f'PIN Binder {kind} pid={pid} from={other} code=0x{code} delivery={rc}'
    for cmd, rc in sorted(set(re.findall(r'FL_FBEX_SIM cmd=([0-9a-f]+) rc=([0-9a-f]+)\b', log))):
        yield f'FBEX simulator ioctl=0x{cmd} rc=0x{rc}'
    for pid, cmd, rc, clear in sorted(set(re.findall(
            r'FL_TEE pid=(\d+) cmd=(c004740e|40a07401|c0a07403) rc=(-?\d+)\b(?: samples=\d+ clear=([01]))?', log))):
        op = {'c004740e': 'login metadata', '40a07401': 'open session', 'c0a07403': 'invoke'}[cmd]
        if cmd == 'c004740e':
            op = {'0': 'login metadata', '1': 'login clear', '': 'login unspecified'}[clear]
        yield f'TEE pid={pid} {op} rc={rc}'
    for side, nr, rc in sorted(set(re.findall(
            r'FL_TEE_IO side=([34]) nr=(211|212) rc=(-?\d+)\b', log))):
        endpoint = 'client' if side == '3' else 'server'
        op = 'sendmsg' if nr == '211' else 'recvmsg'
        yield f'TEE {endpoint} {op} rc={rc}'


def user_storage_samples(log):
    """Service metadata only. Delivery and return status are distinct."""
    pattern = (r'FL_USER_STORAGE via=(manager|daemon) op=(activate|deactivate|lock|unlock|query) '
               r'event=(request|reply) delivery=(-?\d+) status=(-?\d+) samples=(\d+)\b')
    for layer, op, event, delivery, status, count in re.findall(pattern, log):
        if status == '-2147483648' or event != 'reply' or op == 'query':
            status = 'unknown'
        yield f'user storage {layer} {op} {event} delivery={delivery} status={status} sample={count}'


def fscrypt_key_samples(log):
    """Only regular files and directories. FBEX WRITE_UECE on a character
    device has the same command number as FS_IOC_ADD_ENCRYPTION_KEY."""

    commands = {'c0506617': 'add', 'c0406618': 'remove',
                'c0406619': 'remove_all', 'c080661a': 'status'}
    daemon = None
    events = re.compile(
        r'ServiceStart started info (?P<role>[\w.-]+)\(pid (?P<start>\d+) '
        r'|FL_(?:EXIT|STOP|TERMINATE) pid=(?P<end>\d+)\b'
        r'|FL_EL5_IOCTL pid=(?P<pid>\d+) seq=(?P<seq>\d+) code=[0-9a-f]+ '
        r'cmd=(?P<cmd>[0-9a-f]+) kind=[48] rc=(?P<rc>-?\d+)\b'
        r'(?: samples=\d+ target=(?P<target>root|el5|data|other)\b)?')
    for m in events.finditer(log):
        if m['role'] == 'storage_daemon':
            daemon = m['start']
        elif daemon and daemon in (m['start'], m['end']):
            daemon = None
        elif daemon and daemon == m['pid'] and m['cmd'] in commands:
            yield (f'EL5 fscrypt pid={daemon} seq={m["seq"]} '
                   f'op={commands[m["cmd"]]} rc={m["rc"]}' +
                   (f' target={m["target"]}' if m["target"] else ''))


def directory_policy_samples(log):
    """Match only within an installs process and its local Binder request."""
    active = set()
    requests = {}
    pattern = re.compile(
        r'ServiceStart started info (?P<role>[\w.-]+)\(pid (?P<start>\d+) '
        r'|FL_(?:EXIT|STOP|TERMINATE) pid=(?P<end>\d+)\b'
        r'|FL_EL5_(?P<event>REPLY|IOCTL|END) pid=(?P<pid>\d+) (?:from=\d+ )?seq=(?P<seq>[1-9]\d*) '
        r'(?P<detail>stage=(?:app code=3|group code=7) bytes=44 layout=str16 status=0 units=16 delivery=0\b'
        r'|code=28 cmd=400cf554 kind=4 rc=(?P<rc>-?\d+)\b'
        r'|policies=(?P<policies>[12]) last_rc=(?P<last>-?\d+) layout=str8 status=(?P<status>-?\d+) units=16 sent=1\b)')
    for m in pattern.finditer(log):
        if not m['event']:
            pid = m['start'] or m['end']
            if pid in active:
                active.remove(pid)
                requests = {k: v for k, v in requests.items() if k[0] != pid}
            if m['role'] == 'installs':
                active.add(pid)
            continue
        if m['pid'] not in active:
            continue
        key = (m['pid'], m['seq'])
        if m['event'] == 'REPLY' and m['detail'].startswith('stage='):
            requests[key] = (m['detail'].split()[0], [])
        elif key in requests:
            stage, replies = requests[key]
            if m['event'] == 'IOCTL' and m['rc'] is not None:
                if not replies or (stage == 'stage=app' and replies == ['0']):
                    replies.append(m['rc'])
                else:
                    del requests[key]
                continue
            del requests[key]
            if (m['event'] == 'END' and replies and len(replies) == int(m['policies'])
                    and replies[-1] == m['last']):
                result = ','.join(replies)
                yield (f'EL5 directory policy pid={key[0]} seq={key[1]} {stage} '
                       f'cmd=400cf554 rc={result} install_status={m["status"]}')


def storage_key_samples(log):
    """Report ordered observations only. Binder transaction IDs are not logged."""
    roles = {}
    step = 0
    pattern = re.compile(
        r'ServiceStart started info (?P<role>\w+)\(pid (?P<start>\d+) '
        r'|FL_(?:EXIT|TERMINATE|STOP) pid=(?P<end>\d+)\b'
        r'|FL_INSTALL_CALL code=28 scene=(?P<scene>[01])\b'
        r'|FL_INSTALL_REPLY code=28 bytes=\d+ int32=(?P<result>-?\d+) delivery=(?P<rc>-?\d+) scene=(?P<marker>[01])\b'
        r'|FL_DEVICE pid=(?P<dev>\d+)(?: tid=\d+)? path=/dev/fbex_uece rc=(?P<open>-?\d+)\b'
        r'|FL_BINDER receive pid=(?P<to>\d+) from=(?P<sender>\d+) code=(?P<op>31|21)\b'
        r'|FL_BINDER reply pid=(?P<recipient>\d+) from=(?P<peer>\d+) bytes=4 value=(?P<value>-?\d+) code=(?P<reply>31|21)\b')
    for m in pattern.finditer(log):
        if m['role'] or m['end']:
            for name, pid in list(roles.items()):
                if pid in (m['start'], m['end']) or name == m['role']:
                    del roles[name]
                    step = 0
            if m['role'] in ('storage_manager', 'storage_daemon', 'el5_filekey_manager', 'installs'):
                roles[m['role']] = m['start']
            continue
        if len(roles) != 4:
            continue
        manager, daemon, keys = (roles[k] for k in ('storage_manager', 'storage_daemon', 'el5_filekey_manager'))
        if m['scene']:
            step = 1 if not step else 0
            marker = m['scene']
        elif m['result']:
            if step == 6 and marker == m['marker'] and m['result'] == '10030208' and m['rc'] == '0':
                yield (f'EL5 install sample scene_marker={marker} storage_daemon pid={daemon} '
                       'fbex_uece open=-2 storage replies 0x21=-95 0x31=-95 install=10030208')
            step = 0
        elif m['dev'] == daemon:
            if step == 3:
                step = 4 if m['open'] == '-2' else 0
        elif m['to'] in (manager, daemon) or m['peer'] in (manager, daemon):
            pair = (m['to'] or m['peer'], m['sender'] or m['recipient'], m['op'] or m['reply'])
            if pair not in ((manager, keys, '31'), (daemon, manager, '21')):
                continue
            expected = {1: (manager, keys, '31'), 2: (daemon, manager, '21'),
                        4: (daemon, manager, '21'), 5: (manager, keys, '31')}
            if pair == expected.get(step) and (m['op'] if step <= 2 else m['value'] == '-95'):
                step += 1
            else:
                step = 0


def install_samples(log):
    """Power-of-two samples are cumulative lower bounds, never add them."""
    latest = {}
    for code, size, value, rc, scene, count in re.findall(
            r'FL_INSTALL_REPLY code=([0-9a-f]+) bytes=(\d+) int32=(-?\d+) delivery=(-?\d+) '
            r'scene=([01]) samples=(\d+)\b', log):
        if not (int(value) or int(rc) or int(scene) or code in ("4c", "28")):
            continue
        label = f'installs code=0x{code} scene_marker={scene} bytes={size} delivery={rc}'
        if int(size) >= 4:
            label += f' first_int32={value}'
            symbol = install_error(int(value))
            if symbol:
                label += ' ' + symbol
        latest[label] = max(latest.get(label, 0), int(count))
    for pid, nr, error, count in re.findall(
            r'FL_SCENE_IO pid=(\d+) nr=(\d+) error=(-?\d+) samples=(\d+)\b', log):
        op = {'62': 'lseek', '63': 'read', '67': 'pread64', '80': 'fstat', '222': 'mmap'}
        label = f'SceneBoard I/O pid={pid} {op.get(nr, nr)} failed={bool(int(error))}'
        latest[label] = max(latest.get(label, 0), int(count))
    for op, rc, count in re.findall(
            r'FL_BUNDLE op=(publish|open|remove|list) rc=(-?\d+) samples=(\d+)\b', log):
        label = f'public bundle {op} rc={rc}'
        latest[label] = max(latest.get(label, 0), int(count))
    for pid, nr, result, count in re.findall(
            r'FL_TRANSFER pid=(\d+) nr=(71|285) result=(copied|empty|error) rc=-?\d+ samples=(\d+)\b', log):
        op = 'sendfile' if nr == '71' else 'copy_file_range'
        label = f'{op} pid={pid} {result}'
        latest[label] = max(latest.get(label, 0), int(count))
    ops = {'25': 'fcntl', '34': 'mkdirat', '35': 'unlinkat', '38': 'renameat',
           '46': 'ftruncate', '48': 'faccessat', '56': 'openat', '64': 'write',
           '67': 'pread64', '68': 'pwrite64', '79': 'newfstatat', '82': 'fsync',
           '83': 'fdatasync', '222': 'mmap', '276': 'renameat2'}
    for role, nr, error, count, detail in re.findall(
            r'FL_BMS_IO role=([.\w-]+) nr=(\d+) error=(-?\d+) samples=(\d+)\b'
            r'( area=(?:root|manager|resources|temp|copy|nested) mode=(?:read|write|create|directory|path))?', log):
        label = f'BMS storage {role} {ops.get(nr, nr)} error={error}{detail}'
        latest[label] = max(latest.get(label, 0), int(count))
    for service, topic, code, encoding, count in re.findall(
            r'FL_BMS_HINT service=(foundation|installs) topic=([.\w/,: -]+?) code=(\d+) '
            r'encoding=(text|le32|none) samples=(\d+)\b', log):
        label = f'HiLog hint {service} {topic} code={code} encoding={encoding}'
        latest[label] = max(latest.get(label, 0), int(count))
    for source, count in re.findall(r'FL_DIR_NOT_EMPTY source=(directory|bundle) samples=(\d+)\b', log):
        label = f'registry ENOTEMPTY child={source}'
        latest[label] = max(latest.get(label, 0), int(count))
    for kind, result, count in re.findall(
            r'FL_EL5_DIRECTORY kind=([123]) inspect=(-?\d+) samples=(\d+)\b', log):
        target = {'1': 'base', '2': 'database', '3': 'group'}[kind]
        yield f'EL5 directory check target={target} sample={count} rc={result}'
    for direct, nested, count, opens, reads, entries in re.findall(
            r'FL_RMDIR children=(\d+) nested=(\d+) samples=(\d+)\b'
            r'(?: opens=(\d+) reads=(\d+) entries=(\d+)\b)?', log):
        if opens:
            yield (f'installs ENOTEMPTY sample={count} children={direct} nested={nested} '
                   f'local opens={opens} getdents={reads} emitted={entries}')
        label = 'installs ENOTEMPTY ' + ('direct children' if int(direct) else 'descendants only')
        if int(direct) or int(nested):
            latest[label] = max(latest.get(label, 0), int(count))
    for label, n in latest.items():
        yield f'{label} observed>={n}'


def session_evidence(read):
    # Two libraries share the libsms basename. Check the platform SDK file
    # specifically, never the telephony module or a substring of its name.
    for name in ('libsms', 'libabilityms'):
        data = read('/system/lib64/platformsdk/' + name + '.z.so')
        if data is None:
            yield f'platformsdk/{name} unavailable'
            continue
        setter = b'MockSessionManagerService24SetSessionManagerService' in data
        ready = b'bootevent.wms.ready' in data
        yield f'platformsdk/{name} session setter reference={int(setter)} WMS event name={int(ready)}'


def window_samples(log, paths):
    # Regular files only. Linker namespaces and dynamically supplied libraries
    # cannot be inferred from an index or an OpenSo timing record.
    names = {p.rsplit('/', 1)[-1] for p in paths}
    for lib in ('libwms.z.so', 'libscreen_session_manager.z.so', 'libscene_session_manager.z.so'):
        yield f'{lib} indexed regular file={int(lib in names)}'
        for nr, rc in re.findall(
                rf'FL_WINDOW_LIB foundation file={re.escape(lib)} nr=(48|56|79) rc=(-?\d+)\b', log):
            op = {'48': 'faccessat', '56': 'openat', '79': 'newfstatat'}[nr]
            yield f'foundation {op} {lib} rc={rc}'
    for full, partial, hz, rc in re.findall(
            r'FL_PANEL_RATE full=(\d+) partial=(\d+) refresh=(\d+) rc=(-?\d+)\b', log):
        yield f'LCDKit safe rate full={full} partial={partial} target={hz} Hz rc={rc}'


def bms_ready(log, pid):
    # Commercial libbms.z.so writes both true (ProcessMainBundleStatusFinally)
    # and false (ProcessMainBundleInstallFailed) to this key. A notification
    # alone gives neither the value nor the result of the write.
    births = list(re.finditer(rf'ServiceStart started info foundation\(pid {pid} ', log))
    if not births:
        return False
    log = log[births[-1].end():]
    notifications = re.findall(
        rf'Handle set param msgId (\d+) pid {pid} key: bootevent\.bms\.main\.bundles\.ready'
        r'(?=FL_[A-Z]+\b|[^\w.]|$)', log)
    replies = re.findall(
        rf'FL_BMS_PARAM pid={pid} id=(\d+) ready=([01]) acknowledged=([01])\b', log)
    return bool(notifications and replies and replies[-1] == (notifications[-1], '1', '1'))


def milestones(log):
    started = dict(re.findall(r'ServiceStart started info ([\w.-]+)\(pid (\d+) ', log))
    renderer = started.get('render_service', '-1')
    spawn = started.get('appspawn', '-1')
    foundation = started.get('foundation', '-1')
    # Earlier completed startup steps survive a service restart. Never pair
    # a request and its reply across generations or after PID reuse.
    def foundation_runs():
        birth = None
        for m in re.finditer(r'ServiceStart started info foundation\(pid (\d+) '
                             r'|FL_(?:STOP|EXIT|TERMINATE) pid=(\d+)\b'
                             r'|FL_PID_REUSE parent=\d+ child=(\d+)\b', log):
            if birth and (m[1] or birth[1] in (m[2], m[3])):
                yield birth[1], log[birth.start():m.start()]
                birth = None
            if m[1]:
                birth = m
        if birth:
            yield birth[1], log[birth.start():]
    runs = list(foundation_runs())
    def event(pid, key, window=log):
        return bool(re.search(rf'pid {pid} key: bootevent\.{re.escape(key)}(?=FL_|[^\w.]|$)', window))
    def opened(name):
        return bool(re.search(
            rf'FL_DEVICE pid={renderer}(?: tid=\d+)? path=/system/lib64/{re.escape(name)} rc=[1-9]\d*\b', log))
    def appspawn_ack():
        # Client SetParameter success return (0, as opposed to timeout 105), or
        # init's successful parameter-service reply to the same request id.
        # Neither the request receipt nor the boot timer stop alone proves success.
        if re.search(rf'FL_LOG {spawn} [^\n]*?bootevent\.appspawn\.started id:\d+ ret:0\b', log):
            return True
        params = re.findall(
            rf'FL_BOOT_PARAM pid={spawn} service=appspawn id=(\d+) phase=(request|reply) rc=(-?\d+)\b', log)
        requests = {i for i, phase, rc in params if phase == 'request' and rc == '0'}
        replies = {i for i, phase, rc in params if phase == 'reply' and rc == '0'}
        return bool(requests & replies)
    yield 'chip sub-init executed a command', bool(re.search(
        r'init_context\.c:\d+\]Exec cmd [^\n]+ in sub init u:r:chipset_init:s0', log))
    yield 'AppSpawn listener and parameter acknowledgment', (
        f'FL_LISTEN pid={spawn} AppSpawn epoll' in log and event(spawn, 'appspawn.started') and
        appspawn_ack())
    yield 'AppSpawn stream accepted', 'FL_APPSPAWN accept' in log
    if 'FL_GRAPHICS seeded' in log:
        yield 'PID 1 read GL preference', bool(re.search(
            r'\[pid=1\].*GpuApitype value is different, preset value is:2, persist value is:0\b', log))
        for name in ('libEGL_impl.so', 'libGLESv1_impl.so', 'libGLESv2_impl.so',
                     'libGLESv3_impl.so', 'libgallium_dri.so'):
            yield 'renderer opened ' + name, opened(name)
    yield 'render service notification', event(renderer, 'renderservice.ready')
    windows = re.findall(r'FL_WINDOW pid1 still running at (\d+)s\b', log)
    if windows:
        duration = int(windows[-1])
        last = duration if f'FL_CHECK t={duration} pid=1 ' in log else duration - 6
    else:
        # Newer logs omit the FL_WINDOW pid1 liveness line; use the latest
        # FL_CHECK sweep timestamp instead.
        ticks = re.findall(r'FL_CHECK t=(\d+) pid=\d+ ', log)
        last = int(ticks[-1]) if ticks else -1
        # observe() walks children by increasing PID. A capture can end
        # mid-record before reaching the renderer in the final sweep.
        tail = re.search(r'FL_CHECK t=(\d+) pid=(\d+) [^\r\n]*\Z', log)
        if (tail and int(tail[1]) == last and int(tail[2]) < int(renderer)
                and 'rc=' not in tail[0]
                and not re.search(rf'FL_CHECK t={last} pid={renderer} ', log)):
            last -= 6
    lifetime = log.rsplit(f'ServiceStart started info render_service(pid {renderer} ', 1)[-1]
    yield 'renderer running at last sample without observed fault', bool(
        last >= 0 and re.search(
            rf'FL_CHECK t={last} pid={renderer} name=render_service live=1\b', lifetime)
        and not re.search(rf'FL_(?:STOP|EXIT|TERMINATE) pid={renderer}\b|'
                          rf'FL_PID_REUSE parent=\d+ child={renderer}\b|'
                          rf'ServiceStart started info [\w.-]+\(pid {renderer} ', lifetime))
    manager = started.get('samgr', '-1')
    window = registration_window(log, foundation, manager)
    yield 'foundation requested SA 401 publication', bool(re.search(
        rf'FL_SA pid={foundation} op=3 id=401\b', log))
    # Binder records the SA id from the initiating thread's callback-depth
    # slot. Interleaved requests for unrelated SAs do not close that slot.
    # A status or delivery failure must override the legacy insertion trace.
    _, observed, accepted, _ = registration_states(window, foundation, manager)
    # Legacy logs have no transaction-specific FL_SA_RESULT.
    reply = rf'FL_BINDER reply pid={foundation} from={manager} bytes=4 value='
    transaction = rf'FL_SA pid={foundation} op=3 id='
    # A busy boot can interleave several KiB of other services' diagnostics.
    # Concurrent requests to SAMGR (e.g. code 7) can reply during a
    # publication. Only the first registration reply closes this interval.
    boundary = rf'{reply}-?\d+ code=3\b'
    gap = rf'(?:(?!{transaction}|{boundary})[\s\S]){{0,16384}}?'
    for sid in ('401', '4607', '4606'):
        if sid not in observed and re.search(
                rf'{transaction}{sid}\b{gap}SAMGR: insert SA:{sid}_\d+\b{gap}{reply}0 code=3\b', window):
            accepted.add(sid)
        yield f'SAMGR accepted foundation SA {sid}', sid in accepted
    for key in ('appfwk.ready', 'bms.main.bundles.ready', 'wms.ready',
                'lockscreen.ready', 'launcher.ready'):
        if key == 'wms.ready':
            yield key, any(event(f, key, window) for f, window in runs)
        elif key in ('lockscreen.ready', 'launcher.ready'):
            # PID 1 may receive a late request and log "stop timer" even
            # when the deadline check expires the timer in the same ioctl.
            name = re.escape(key)
            yield key + ' requested', bool(re.search(
                rf'Handle set param msgId \d+ pid \d+ key: bootevent\.{name}(?=FL_|[^\w.]|$)', log))
            ops = re.findall(rf'FL_BBOX_TIMER ms=\d+ pid=1 op=(start|stop|expire) slot=\d+ name={name} ', log)
            yield key, bool(ops and ops[-1] == 'stop')
        elif key == 'bms.main.bundles.ready':
            yield key, bms_ready(log, foundation)
        else:
            yield key, event(foundation, key)
    yield 'SceneBoard label success reply observed', bool(re.search(
        r'FL_INSTALL_REPLY code=4 bytes=4 int32=0 delivery=0 scene=1 samples=[1-9]\d*\b', log))
    yield 'SceneBoard package opened by foundation', any(re.search(
        rf'FL_DEVICE pid={f}(?: tid=\d+)? path=/system/app/SceneBoard/SceneBoard\.hap rc=[1-9]\d*\b', window)
        for f, window in runs)

def capture_summary(ppm):
    """Validate a QEMU P6 dump in either qemu_display.integrated_size mode."""
    for width, height in ((1024, 600), (1920, 1080), (2560, 1440)):
        header = f'P6\n{width} {height}\n255\n'.encode('ascii')
        if len(ppm) == len(header) + width * height * 3 and ppm.startswith(header):
            break
    else:
        raise ValueError('Malformed QEMU capture. Desktop unverified.')
    # Non-console colors can come from an animation or the startup guide.
    palette = {bytes.fromhex(c) for c in ('000000', '4fdfcf', 'ff976a', 'c9d5e4')}
    other = sum(ppm[i:i+3] not in palette for i in range(len(header), len(ppm), 3))
    return f'{other} pixels outside console palette. Desktop unverified.'


if __name__ == '__main__':
    run = Path(sys.argv[1])
    log = (run/'fl-init.log').read_text(errors='replace')
    for line in subsystem_samples(log):
        print(line)
    for label, present in milestones(log):
        print('SEEN' if present else 'MISSING', label)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'update-loader'))
    from drivers import entries
    from index_io import chunks
    indexed = dict(entries(run, 'harmony.root'))
    def read_sdk(path):
        entry = indexed.get(path)
        if entry and entry[2] <= (16 << 20):
            return b''.join(chunks(run, *entry))
    for line in foundation_profile(log, read_sdk):
        print(line)
    for line in session_evidence(read_sdk):
        print(line)
    paths = indexed.keys()
    for line in window_samples(log, paths):
        print(line)
    for line in package_scan(log, paths):
        print(line)
    for line in fork_samples(log):
        print(line)
    for line in event_samples(log):
        print(line)
    for line in startup_samples(log):
        print(line)
    for line in storage_samples(log):
        print(line)
    for line in binder_samples(log):
        print(line)
    from bms_dictionary import read_ota, timeline
    try:
        dictionary = read_ota(run)
    except ValueError:
        print('BMS dictionary unavailable')
    else:
        for line in timeline(log, *dictionary):
            print(line)
    for line in foundation_history(log):
        print(line)
    for line in account_window(log):
        print(line)
    for line in service_exits(log):
        print(line)
    for line in service_stops(log):
        print(line)
    for line in usb_samples(log):
        print(line)
    for line in signing_samples(log):
        print(line)
    for line in volume_samples(log):
        print(line)
    for line in provider_samples(log):
        print(line)
    for line in installer_windows(log):
        print(line)
    for line in bms_sites(log):
        print(line)
    for line in tee_samples(log):
        print(line)
    for line in user_storage_samples(log):
        print(line)
    for line in fscrypt_key_samples(log):
        print(line)
    for line in directory_policy_samples(log):
        print(line)
    for line in storage_key_samples(log):
        print(line)
    for line in install_samples(log):
        print(line)
    for line in service_resources(log):
        print(line)
    for line in memory_samples(log):
        print(line)
    capture = run/'console.ppm'
    if not capture.is_file():
        sys.exit('Final QEMU capture unavailable. Desktop unverified.')
    if capture.stat().st_mtime_ns < (run/'fl-init.log').stat().st_mtime_ns and 'FL_WINDOW pid1 still running' not in log:
        sys.exit('Incomplete boot with a possibly stale capture. Desktop unverified.')
    try:
        print(capture_summary(capture.read_bytes()))
    except ValueError as error:
        sys.exit(str(error))
