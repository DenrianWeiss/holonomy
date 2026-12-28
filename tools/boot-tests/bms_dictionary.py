"""Correlate HiLog dictionary references with static BMS format strings."""
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'update-loader'))
from drivers import entries
from index_io import chunks

EVENT = re.compile(r'FL_BMS_DICT module=([0-9a-f]{1,8}) offset=([0-9a-f]{1,5}) '
                   r'scene=([01]) candidate=(\d+) samples=(\d+)\b(?: provider=([01]))?')


def dictionary(elf):
    if len(elf) < 64 or elf[:6] != b'\x7fELF\x02\x01':
        raise ValueError('expected ELF64 little endian')
    table, = struct.unpack_from('<Q', elf, 40)
    stride, count, names = struct.unpack_from('<HHH', elf, 58)
    if stride != 64 or table + count * stride > len(elf) or names >= count:
        raise ValueError('invalid section table')

    def section(i):
        off, size = struct.unpack_from('<QQ', elf, table + stride * i + 24)
        if off + size > len(elf):
            raise ValueError('invalid section range')
        return elf[off:off + size]

    strings = section(names)
    module = formats = None
    for i in range(count):
        start, = struct.unpack_from('<I', elf, table + stride * i)
        if strings.startswith(b'.note.gnu.build-id\0', start):
            note = section(i)
            if len(note) == 32 and note[:16] == struct.pack('<III4s', 4, 16, 3, b'GNU\0'):
                module, = struct.unpack_from('<I', note, 16)
        if strings.startswith(b'_hilog_\0', start):
            formats = section(i)
    if module is None or not formats:
        raise ValueError('missing dictionary or build id')
    return module, formats


def read_ota(run, lib="libbms.z.so"):
    for name, info in entries(run, 'harmony.root'):
        if name == '/system/lib64/' + lib:
            if info[2] > 64 << 20:
                raise ValueError('unexpected BMS image size')
            return dictionary(b''.join(chunks(run, *info)))
    raise ValueError('no BMS library in OTA')


# OpenHarmony bundlemanager_bundle_framework, appexecfwk_errors.h.
# Decode only fields whose source is BMS, never unrelated syscall results.
def bms_code(value):
    names = {
        "8519727": "ERR_APPEXECFWK_INSTALL_DEPENDENT_MODULE_NOT_EXIST",
        "8521220": "ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST",
    }
    return f"{value} ({names[value]})" if value in names else value


def timeline(log, module, formats):
    """Ordered observations, without assuming concurrent installs share a transaction."""
    points = []
    for reply in re.finditer(r'FL_PROVIDER_REPLY code=1c bytes=4 status=(-?\d+) delivery=0\b', log):
        points.append((reply.start(), 'Animatronix 0x1c reply=' + reply[1]))
    for event in EVENT.finditer(log):
        build, offset, scene, candidate, _, provider = event.groups()
        start = int(offset, 16)
        if int(build, 16) != module or start >= len(formats):
            continue
        stop = formats.find(b'\0', start, start + 2048)
        if stop <= start:
            continue
        template = formats[start:stop]
        if provider == '1' and b'dependency not found' in template:
            points.append((event.start(), 'BMS missing dependency with Animatronix marker'))
        if scene == '1' and b'install failed, errCode' in template:
            points.append((event.start(), 'SceneBoard install failure candidate=' + bms_code(candidate)))
    pids = {}
    for service, pid in re.findall(r'ServiceStart started info (foundation|accountmgr)\(pid (\d+) ', log):
        pids.setdefault(service, set()).add(pid)
    if len(pids.get('foundation', ())) == len(pids.get('accountmgr', ())) == 1:
        f, a = next(iter(pids['foundation'])), next(iter(pids['accountmgr']))
        request = re.search(rf'FL_ACCOUNT_CALL pid={f} from={a} code=0\b', log)
        if request:
            points.append((request.start(), 'account creation request'))
            response = re.compile(rf'FL_BINDER reply pid={a} from={f} bytes=4 value=(-?\d+) code=0\b')
            reply = response.search(log, request.end())
            if reply and not request.re.search(log, request.end(), reply.start()):
                points.append((reply.start(), 'account creation reply=' + bms_code(reply[1])))
    last, line = 0, 1
    for pos, label in sorted(points):
        line += log.count('\n', last, pos)
        last = pos
        yield f'boot line {line} {label}'


def correlate(log, module, formats):
    # Timestamps are not available on every record. Phase is observed
    # ordering only. Bound output to static templates, never guest arguments.
    begin = log.find('FL_INSTALL_BEGIN seq=1')
    end = log.find('FL_INSTALL_END seq=1')
    for event in EVENT.finditer(log):
        build, offset, scene, candidate, samples, provider = event.groups()
        off = int(offset, 16)
        if int(build, 16) != module or off >= len(formats):
            continue
        stop = formats.find(b'\0', off, off + 2048)
        if stop <= off:
            continue
        fmt = formats[off:stop].decode('utf-8', errors='replace')
        if not fmt.isprintable():
            continue
        phase = 'unbounded' if begin == -1 else 'before' if event.start() < begin else (
            'after' if 0 <= end < event.start() else 'during')
        yield (f'{phase} offset={offset} scene={scene} candidate={candidate} '
               f'samples={samples} provider={provider or "unknown"} {fmt[:160]}' )


if __name__ == '__main__':
    run = Path(sys.argv[1])
    log = (run / 'fl-init.log').read_text(errors='replace')
    for lib in ('libbms.z.so', 'libinstalls.z.so'):
        for row in correlate(log, *read_ota(run, lib)):
            print(lib, row)
