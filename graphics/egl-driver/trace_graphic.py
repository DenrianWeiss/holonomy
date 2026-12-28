"""Enable graphic tracing and optional RenderService diagnostics in a separate diagnostic index."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

from assemble import entry, header, read_index
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'update-loader'))
from index_io import chunks


def derive(source, drawops=False, no_start_cache=False, keep_trace=False, direct=False):
    raw = (source / 'harmony.root').read_bytes()
    records, _, _ = read_index(raw)
    index = dict(records)
    mesa_libs = {b'/system/lib64/libEGL_impl.so', b'/system/lib64/libGLESv1_impl.so',
                 b'/system/lib64/libGLESv2_impl.so', b'/system/lib64/libGLESv3_impl.so',
                 b'/system/lib64/libgallium_dri.so'}
    if not mesa_libs <= set(index):
        raise ValueError('source index lacks Mesa software-GL libraries; use a refresh.py-derived image')
    def payload(path):
        offset, size, _, ranges = index[path]
        return b''.join(chunks(source, raw, offset, size, ranges))
    config = json.loads(payload(b'/system/etc/hiview/hitrace_utils.json'))
    tags = [v['graphic']['tag_offset'] for v in config.values()
            if isinstance(v, dict) and 'graphic' in v]
    if tags != [38]:
        raise ValueError('unexpected graphic tag')
    path = b'/system/etc/param/hitrace.para'
    para = payload(path)
    field = b'debug.hitrace.tags.enableflags='
    if para.splitlines().count(field + b'0') != 1:
        raise ValueError('expected disabled tracing')
    data = para.replace(field + b'0\n', field + str(1 << tags[0]).encode() + b'\n')
    if data == para:
        raise ValueError('unexpected parameter format')
    result = bytearray(raw)
    result.extend(bytes(-len(raw) % 4096))
    index[path] = (len(result), len(data), index[path][2], 0)
    pos = header.size + list(index).index(path) * entry.size
    entry.pack_into(result, pos, path, *index[path])
    result.extend(data)
    if keep_trace:
        # init.cfg triggers init-hitrace after the parameter defaults are loaded.
        path = b'/system/etc/init/hitrace.cfg'
        data = payload(path)
        reset = b'setparam debug.hitrace.tags.enableflags 0'
        jobs = json.loads(data)['jobs']
        if (data.count(reset) != 1 or
                sum(reset.decode() in job.get('cmds', []) for job in jobs
                    if job.get('name') == 'init-hitrace') != 1):
            raise ValueError('unexpected init-hitrace reset')
        data = data.replace(reset, reset[:-1] + str(1 << tags[0]).encode())
        result.extend(bytes(-len(result) % 4096))
        index[path] = (len(result), len(data), index[path][2], 0)
        pos = header.size + list(index).index(path) * entry.size
        entry.pack_into(result, pos, path, *index[path])
        result.extend(data)
    flags = {}
    if drawops:
        flags.update(dict.fromkeys((b'persist.rosen.drawoptrace.enabled', b'persist.rosen.rendernodetrace.enabled',
                                    b'persist.sys.graphic.commandLenPrefix.enabled'), b'1'))
    if no_start_cache:
        flags[b'persist.sys.graphic.uifirst.startingWindow.cache.enable'] = b'0'
    if flags:
        path = b'/system/etc/param/graphic.para'
        data = payload(path)
        for key, value in flags.items():
            if any(line.split(b'=', 1)[0].strip() == key for line in data.splitlines()):
                raise ValueError('existing RenderService trace configuration')
            data = data.rstrip(b'\n') + b'\n' + key + b'=' + value + b'\n'
        result.extend(bytes(-len(result) % 4096))
        index[path] = (len(result), len(data), index[path][2], 0)
        pos = header.size + list(index).index(path) * entry.size
        entry.pack_into(result, pos, path, *index[path])
        result.extend(data)
    if direct:
        # UIFirstParam::isUIFirstEnable_ is parsed from graphic_config.xml;
        # RSSystemProperties::GetUIFirstEnabled has no callers in this ROM.
        old = b'<FeatureSwitch name="UIFirstEnabled" value="true"/>'
        new = b'<FeatureSwitch name="UIFirstEnabled" value="false"/>'
        changed = 0
        for path in sorted(p for p in index if p.endswith(b'graphic_config.xml')):
            offset, size, _, ranges = index[path]
            payload_data = b''.join(chunks(source, raw, offset, size, ranges))
            if payload_data.count(old) != 1:
                continue
            data = payload_data.replace(old, new)
            result.extend(bytes(-len(result) % 4096))
            index[path] = (len(result), len(data), index[path][2], 0)
            pos = header.size + list(index).index(path) * entry.size
            entry.pack_into(result, pos, path, *index[path])
            result.extend(data)
            changed += 1
        if not changed:
            raise ValueError('no UIFirstEnabled XML switch found')
    if read_index(result)[0] != index:
        raise ValueError('unexpected directory changes')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('target', type=Path)
    parser.add_argument('--drawops', action='store_true', help='also trace RenderService drawing and nodes')
    parser.add_argument('--no-start-cache', action='store_true',
                        help='exercise the regular UIFirst path for starting windows')
    parser.add_argument('--keep-trace', action='store_true',
                        help='keep the graphic tag enabled when init-hitrace resets tracing')
    parser.add_argument('--direct', action='store_true',
                        help='use standard direct rendering without UIFirst layer caches')
    args = parser.parse_args()
    if args.target.exists() or args.target.is_symlink():
        parser.error('choose a fresh destination')
    with tempfile.TemporaryDirectory(dir=args.target.parent) as tmp:
        dest = Path(tmp) / 'run'
        dest.mkdir()
        (dest / 'harmony.root').write_bytes(derive(args.source, args.drawops, args.no_start_cache, args.keep_trace, args.direct))
        for name in ['harmony.ram'] + [f'pages{i}.img' for i in range(4)]:
            (dest / name).symlink_to((args.source / name).resolve(strict=True))
        dest.rename(args.target)
    print('Enabled graphic tag 38 in', args.target)
