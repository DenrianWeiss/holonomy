"""Integrated kernel/OTA launch checks, independent of desktop acceptance."""
import re


def verify_signing_policy(log):
    """Acceptance for the downloaded release. Require both driver and guest results."""
    if 'FL_EXT4 op=sign-policy rc=0\n' not in log:
        raise ValueError('missing native policy.31 load')
    results = re.findall(r'FL_SIGN_DEVICE ioctl=(40106b10|40406b01) rc=(-?\d+)\b', log)
    if results != [('40106b10', '0')] + [('40406b01', '0')] * 9:
        raise ValueError('expected root activation and nine successful guest chain additions')
    if re.findall(r'FL_EXT4 op=chain-ioctl rc=(-?\d+)\b', log) != ['0'] * 9:
        raise ValueError('missing native chain ioctl confirmations')


def verify_launch(log, seconds):
    if 'kthread_set_per_cpu+' in log:
        raise ValueError('per-CPU kernel worker binding warning')
    for i in range(4):
        if not re.search(rf'FL_DISK id={i} slot=\d+ read-only bytes=[1-9]', log):
            raise ValueError(f'missing read-only disk {i}')
    pos = 0
    for marker in ('FL_CORE_LOAD linked',
                   'FL_CORE_START returned from liblinux_kernel_init',
                   'FL_CORE_START returned from liblinux_do_initcalls',
                   'FL_EXT4 op=mount-rw rc=0',
                   'FL_CORE_ROOT liblinux VFS delivered four ELF images',
                   'FL_CORE_ELF stage=0 exe=/init ',
                   'FL_LOADED pid=1 exe=/bin/init_early ',
                   'Start init first stage.',
                   'argv1=--second-stage',
                   'FL_CORE_ELF stage=1 exe=/bin/init ',
                   'FL_LOADED pid=1 exe=/system/bin/init ',
                   'FL_CHECK t=18 pid=1 name=init live=1 ',
                   'FL_VOLUME unmounted',
                   f'FL_WINDOW pid1 still running at {seconds}s',
                   'Boot-test-successful!'):
        i = log.find(marker, pos)
        if i < 0:
            raise ValueError(f'missing or out-of-order launch milestone {marker}')
        pos = i + len(marker)
    if re.search(r'FL_(?:STOP|EXIT) pid=1 |FL_CORE_READ |ZIRCON KERNEL PANIC', log):
        raise ValueError('kernel or PID 1 failure during observation')
    if seconds >= 90:
        verify_nve(log)


def verify_nve(log):
    """Check the chipset init process and the actual NVE ownership change."""
    if re.search(r'wait for file:/dev/nve0 failed|Failed to change owner for /dev/nve0\b', log):
        raise ValueError('chipset init failed to wait for or chown /dev/nve0')
    domain = 'u:r:chipset_init:s0'
    cursor = 0
    for pattern in (r'FL_SUBINIT_CONTEXT setcurrent=1 dyntransition=1\b',
                    r'FL_SUBINIT_CONTEXT committed\b',
                    rf'\[pid=(\d+)\]\[PLUGIN\][^\n]*SubInitMain, sub init {domain}\[\1\] enter\b'):
        match = re.compile(pattern).search(log, cursor)
        if not match:
            raise ValueError(f'missing or out-of-order chipset init milestone {pattern}')
        cursor = match.end()
    prefix = rf'\[pid={match[1]}\]\[PLUGIN\][^\n]*Exec cmd '
    for command in (r'wait +/dev/nve0', r'chown +oeminfo_nvme_server system /dev/nve0'):
        # A separate runner can emit its FL_* trace before the newline.
        match = re.compile(prefix + rf"'{command}' in sub init {domain}(?=\s|FL_[A-Z]|$)").search(log, cursor)
        if not match:
            raise ValueError(f'missing or out-of-order chipset init command {command}')
        cursor = match.end()
    if not re.compile(r'FL_NVE owner=5004 group=1000\b').search(log, cursor):
        raise ValueError('missing /dev/nve0 ownership change')


def verify_init_policy(log):
    """Require both the supervisor checks and the commercial init response."""
    if 'main, load_policy failed.' in log or 'Security load policy failed' in log:
        raise ValueError('init reported a policy load failure')
    cursor = 0
    for pattern in (r'FL_LOADED pid=1 exe=/system/bin/init ',
                    r'Found precompiled policy, load /vendor/etc/selinux/prebuild_sepolicy/policy\.31\b',
                    r'FL_POLICY accepted bytes=[1-9]\d*\b',
                    r'\[pid=1\][^\n]*main, load_policy success\.',
                    r'FL_INIT_CONTEXT setcurrent=1 dyntransition=1\b',
                    r'FL_INIT_CONTEXT committed\b'):
        match = re.compile(pattern).search(log, cursor)
        if not match:
            raise ValueError(f'missing or out-of-order init policy milestone {pattern}')
        cursor = match.end()


def verify_platform(log):
    """Commercial init and later callers should see one kernel per VM."""
    seen = re.findall(r'FL_UNAME pid=(\d+) release=(\S+) machine=(\S+)', log)
    kernels = {(release, arch) for _, release, arch in seen}
    if not any(pid == '1' for pid, _, _ in seen) or len(kernels) != 1:
        raise ValueError('missing PID 1 uname or inconsistent guest kernels')
    release, arch = kernels.pop()
    if arch != 'aarch64' or not re.match(r'\d+\.\d+\.', release):
        raise ValueError('unexpected guest kernel identity')
    if 'Create /dev/random device node failed' in log:
        raise ValueError('init could not find or create /dev/random')


def usb_netlink(log, pid):
    """Pair a USB host netlink socket with its subsequent group 1 bind."""
    sockets = set()
    binds = []
    events = (rf'FL_USB_NETLINK (?:type=2 protocol=15 pid={pid} fd=(\d+)\b'
              rf'|bind fd=(\d+) groups=([a-f0-9]+) rc=(-?\d+) pid={pid}\b)')
    for match in re.finditer(events, log):
        fd, bound, groups, rc = match.groups()
        if fd is not None:
            sockets.add(fd)
        elif bound in sockets and int(groups, 16) & 1:
            binds.append((int(bound), int(rc)))
    return binds


def verify_usb(log):
    pids = set(re.findall(r'ServiceStart started info usb_host\(pid (\d+) uid 3023\)', log))
    if len(pids) != 1:
        raise ValueError('expected one USB host')
    pid = pids.pop()
    if re.search(rf'FL_STOP pid={pid}\b', log):
        raise ValueError('USB host fault')
    if not any(rc == 0 for _, rc in usb_netlink(log, pid)):
        raise ValueError('missing USB host netlink group 1 bind')
    for pattern in (r'FL_EXT4 op=configfs rc=0\b', r'FL_EXT4 op=sysfs rc=0\b',
                    r'FL_USB_VIEW pid=\d+ node=3 op=1 rc=0\b',
                    rf'FL_DEVICE pid={pid} path=/sys/bus/usb/devices rc=[1-9]\d*\b',
                    rf'FL_USB_VIEW pid={pid} node=0 op=4 rc=0 bytes=[1-9]\d*\b',
                    rf'FL_CHECK t=84 pid={pid} name=hdf_devhost live=1\b'):
        if not re.search(pattern, log):
            raise ValueError(f'missing USB evidence {pattern}')


def child_notifications(log):
    """Compare unshifted signalfd status with wait4 and init's own handler."""
    waits = {(int(child), int(status)) for child, status in re.findall(
        r'FL_WAIT parent=1 child=(\d+) status=(\d+)\b', log)}
    received = {(int(child), int(status)) for child, status in re.findall(
        r'\[pid=1\][^\n]*?SIGCHLD received, pid:(\d+) uid:\d+ status:(\d+)\.', log)}
    events = set()
    for child, code, status in re.findall(
            r'FL_CHILD_EVENT parent=1 child=(\d+) code=([12]) status=(\d+)\b', log):
        events.add((int(child), int(status) << 8 if code == '1' else int(status)))
    # Standard signals coalesce. One notification can cause several waits.
    return events, waits, received


def verify_child_events(log):
    masks = re.findall(r'FL_SIGNALFD pid=1 fd=\d+ mask=([a-f0-9]+) flags=', log)
    if not any(int(mask, 16) & 0x10000 for mask in masks):
        raise ValueError('init did not subscribe to SIGCHLD')
    events, waits, received = child_notifications(log)
    if not events & waits & received:
        raise ValueError('missing matching SIGCHLD, wait4 and commercial init handler')


def verify_device_events(log, seconds):
    for tag, pid in [('EARLY', '1'), ('UEVENTD', None)]:
        if not pid:
            started = re.search(r'ServiceStart started info ueventd\(pid (\d+) uid 1004\)', log)
            if not started:
                raise ValueError('missing ueventd launch')
            pid = started[1]
        fds = {}
        for item in re.finditer(rf'FL_{tag}_NETLINK type=(\d+) protocol=15 pid={pid} fd=(\d+)\b', log):
            if (int(item[1]) & 15) in (2, 3):
                fds.setdefault(item[2], item.end())
        binds = re.finditer(rf'FL_{tag}_NETLINK bind fd=(\d+) groups=([a-f0-9]+) rc=0 pid={pid}\b', log)
        if not any(m[1] in fds and fds[m[1]] < m.start() and int(m[2], 16) & 1 for m in binds):
            # Commercial init may create the service socket before fork.
            # Require both the original bind and the post-exec hub proof.
            inherited = re.finditer(
                rf'FL_UEVENTD_NETLINK inherited fd=(\d+) type=[23] port=[1-9]\d* '
                rf'groups=([a-f0-9]+) read=0 pid={pid}\b', log)
            if tag != 'UEVENTD' or not any(
                    int(m[2], 16) & 1 and re.search(
                        rf'FL_KOBJECT_NETLINK bind fd={m[1]} groups={m[2]} rc=0 pid=1\b',
                        log[:m.start()]) for m in inherited):
                raise ValueError(f'missing {tag} uevent socket and group 1 bind')
    if not re.search(rf'\[pid={pid}\]\[ueventd\][^\n]*Ueventd started, trigger uevent', log):
        raise ValueError('ueventd did not report startup')
    if (f'FL_CHECK t={seconds-6} pid={pid} name=ueventd live=1 ' not in log or
            re.search(rf'FL_(STOP|EXIT) pid={pid}\b', log)):
        raise ValueError('ueventd did not survive observation')
