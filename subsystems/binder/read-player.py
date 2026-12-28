#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode only dictionary formats from this run's ROM. Do not read IPC payloads."""
import argparse
from collections import Counter
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'update-loader'))
from drivers import entries
from index_io import chunks


def dictionary(data):
    if not data.startswith(b'\x7fELF\x02\x01') or len(data) < 64:
        return None
    off, = struct.unpack_from('<Q', data, 40)
    stride, count, idx = struct.unpack_from('<HHH', data, 58)
    if not count or idx >= count or stride != 64 or off + count * stride > len(data):
        return None

    def section(i):
        at = off + i * stride
        name, = struct.unpack_from('<I', data, at)
        start, size = struct.unpack_from('<QQ', data, at + 24)
        return name, data[start:start+size]

    names = section(idx)[1]
    build = table = None
    for i in range(count):
        name, = struct.unpack_from('<I', data, off + i * stride)
        if names.startswith(b'.note.gnu.build-id\0', name):
            note = section(i)[1]
            if len(note) >= 20 and note[12:16] == b'GNU\0':
                build, = struct.unpack_from('<I', note, 16)
        if names.startswith(b'_hilog_\0', name):
            table = section(i)[1]
    if build and table:
        return build, table
    return None


def read_tables(root, modules):
    result = {}
    for path, entry in entries(root, 'harmony.root'):
        if not path.startswith('/system/lib64/') or not path.endswith('.so'):
            continue
        if not re.search(r'ace_compatible|media|codec|player|histreamer|resource_manager|resmgr|libipc_single', path):
            continue
        item = dictionary(b''.join(chunks(root, *entry)))
        if item and item[0] in modules:
            key, table = item
            if key in result and result[key][1] != table:
                raise ValueError('ambiguous dictionary id')
            result[key] = (Path(path).name, table)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('run', type=Path)
    ap.add_argument('--start', type=int, default=0, help='first millisecond to include')
    ap.add_argument('--pid', type=int, action='append')
    args = ap.parse_args()
    rows = []
    for no, line in enumerate((args.run / 'fl-init.log').open(errors='replace'), 1):
        for match in re.finditer(r'FL_PLAYER_(LOG|IPC|FILE|RESET|ZIP|PATH|ROOT) (.*?)(?=FL_|$)', line):
            fields = dict(re.findall(r'(\w+)=([^\s]+)', match[2]))
            if not {'pid', 'ms'} <= fields.keys() or not fields['ms'].isdigit() or not fields['pid'].isdigit():
                continue
            if match[1] == 'LOG' and not all(re.fullmatch(r'[0-9a-fA-F]{1,8}', fields.get(k, ''))
                                             for k in ('module', 'fmt')):
                continue  # truncated or interleaved serial record
            if int(fields['ms']) < args.start or (args.pid and int(fields['pid']) not in args.pid):
                continue
            rows.append((no, match[1], fields, match[0].strip()))
    modules = Counter(int(r[2]['module'], 16) for r in rows if r[1] == 'LOG' and r[2].get('module') not in (None, '0'))
    tables = read_tables(args.run, modules) if modules else {}
    unknown = Counter()
    for no, typ, fields, raw in rows:
        if typ != 'LOG':
            print(f'L{no} {raw}')
            continue
        key = int(fields.get('module', '0'), 16)
        fmt = int(fields.get('fmt', '0'), 16)
        if key in tables:
            name, table = tables[key]
            end = table.find(b'\0', fmt, fmt + 512)
            if end > fmt:
                msg = table[fmt:end].decode(errors='replace')
                print(f"L{no} {fields['ms']} pid={fields['pid']} lvl={fields.get('level')} {name}+{fmt:x} {msg}")
                continue
        unknown[f'{key:x}'] += 1
        if fields.get('kind') != '-':
            print(f'L{no} {raw}')
    print('records', len(rows), 'unresolved', dict(unknown))


if __name__ == '__main__':
    main()
