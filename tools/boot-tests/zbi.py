"""Minimal ZBI merger for the boot test harness.

Supports the subset used by boot.py/fscrypt_restart.py: adding or replacing
BOOTFS files with -e target=source, and replacing CMDLINE text after -T CMDLINE.
"""
import hashlib
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ITEM_MAGIC = 0xB5781729
ITEM_MAGIC_HI = 0x4A87E8D6
FLAG_CRC = 0x20000
BOOTFS_MAGIC = 0xA56D3FF9
PAGE = 4096


def align(value, size):
    return (value + size - 1) & ~(size - 1)


def parse_items(data):
    items = []
    off = 0
    while off + 32 <= len(data):
        if struct.unpack_from('<I', data, off + 24)[0] != ITEM_MAGIC:
            raise ValueError(f'bad ZBI item magic at {off}')
        kind, length, extra, flags = struct.unpack_from('<IIII', data, off)
        payload = data[off + 32:off + 32 + length]
        if len(payload) != length:
            raise ValueError('truncated ZBI item')
        items.append({'type': kind, 'extra': extra, 'flags': flags, 'payload': payload,
                      'raw': data[off:off + 32 + align(length, 8)]})
        off += 32 + align(length, 8)
    if off != len(data):
        raise ValueError('trailing bytes after ZBI items')
    return items


def make_header(kind, payload, extra, flags):
    header = bytearray(struct.pack('<IIII', kind, len(payload), extra, flags) + b'\0' * 8)
    header += struct.pack('<I', ITEM_MAGIC)
    if flags & FLAG_CRC:
        crc = zlib.crc32(header + b'\0\0\0\0' + payload) & 0xffffffff
        header += struct.pack('<I', crc)
    else:
        header += struct.pack('<I', ITEM_MAGIC_HI)
    return bytes(header) + payload + b'\0' * (align(len(payload), 8) - len(payload))


def parse_bootfs(raw):
    magic, dirsize = struct.unpack_from('<II', raw, 0)
    if magic != BOOTFS_MAGIC:
        raise ValueError('bad BOOTFS magic')
    entries = {}
    pos = 16
    end = 16 + dirsize
    while pos < end:
        name_len, data_len, offset = struct.unpack_from('<III', raw, pos)
        pos += 12
        if pos + name_len > end:
            raise ValueError('truncated BOOTFS directory')
        name = raw[pos:pos + name_len].split(b'\0', 1)[0].decode()
        pos += align(name_len, 4)
        if offset + data_len > len(raw):
            raise ValueError('BOOTFS data out of range')
        entries[name] = raw[offset:offset + data_len]
    if pos != end:
        raise ValueError('bad BOOTFS directory size')
    return entries


def build_bootfs(entries):
    names = sorted(entries)
    dirsize = sum(12 + align(len(name.encode()) + 1, 4) for name in names)
    data_start = align(16 + dirsize, PAGE)
    head = bytearray(data_start)
    struct.pack_into('<II', head, 0, BOOTFS_MAGIC, dirsize)
    pos = 16
    body = bytearray()
    seen = {}
    next_offset = data_start
    for name in names:
        payload = entries[name]
        key = hashlib.sha256(payload).digest()
        offset = seen.get(key)
        if offset is None:
            offset = next_offset
            seen[key] = offset
            body += payload
            pad = align(len(payload), PAGE) - len(payload)
            body += b'\0' * pad
            next_offset = offset + align(len(payload), PAGE)
        name_bytes = name.encode() + b'\0'
        struct.pack_into('<III', head, pos, len(name_bytes), len(payload), offset)
        pos += 12
        head[pos:pos + len(name_bytes)] = name_bytes
        pos += align(len(name_bytes), 4)
    return bytes(head) + bytes(body)


def compress(data):
    zstd = '/opt/homebrew/bin/zstd'
    if not Path(zstd).exists():
        zstd = 'zstd'
    proc = subprocess.run([zstd, '-q', '-c', '-3'], input=data,
                          stdout=subprocess.PIPE, check=True)
    return proc.stdout


def merge(base_path, output_path, files, cmdline):
    base = Path(base_path).read_bytes()
    outer = parse_items(base)
    if len(outer) != 1 or outer[0]['type'] != 0x544F4F42:
        raise ValueError('expected a BOOT container ZBI')
    container = outer[0]
    inner = parse_items(container['payload'])
    bootfs_index = next((i for i, item in enumerate(inner) if item['type'] == 0x42534642), None)
    if bootfs_index is None:
        raise ValueError('input ZBI has no BOOTFS item')
    entries = parse_bootfs(subprocess.run(
        ['/opt/homebrew/bin/zstd', '-q', '-d', '-c'], input=inner[bootfs_index]['payload'],
        stdout=subprocess.PIPE, check=True).stdout)
    for target, source in files:
        entries[target] = Path(source).read_bytes()
    raw = build_bootfs(entries)
    item = inner[bootfs_index]
    payload = compress(raw)
    inner[bootfs_index] = {'type': 0x42534642, 'extra': len(raw), 'flags': item['flags'],
                           'payload': payload, 'raw': make_header(0x42534642, payload, len(raw),
                                                                  item['flags'])}
    if cmdline is not None:
        cmd_index = next((i for i, item in enumerate(inner) if item['type'] == 0x4C444D43), None)
        previous = inner[cmd_index]['payload'].rstrip(b'\0') if cmd_index is not None else b''
        payload = (previous + (b' ' if previous else b'') + cmdline.encode() + b'\0')
        flags = inner[cmd_index]['flags'] if cmd_index is not None else 0x30000
        encoded = make_header(0x4C444D43, payload, 0, flags)
        if cmd_index is None:
            inner.append({'type': 0x4C444D43, 'extra': 0, 'flags': flags,
                          'payload': payload, 'raw': encoded})
        else:
            inner[cmd_index] = {'type': 0x4C444D43, 'extra': 0, 'flags': flags,
                                'payload': payload, 'raw': encoded}
    body = b''.join(item['raw'] for item in inner)
    header = bytearray(container['raw'][:32])
    struct.pack_into('<II', header, 0, 0x544F4F42, len(body))
    Path(output_path).write_bytes(bytes(header) + body)


def main(argv):
    output = None
    base = None
    files = []
    cmdline = None
    current_type = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == '-o':
            i += 1
            output = argv[i]
        elif arg == '-e':
            i += 1
            value = argv[i]
            if current_type == 'CMDLINE':
                cmdline = value
            else:
                if '=' not in value:
                    raise ValueError('manifest entry needs target=source')
                target, source = value.split('=', 1)
                files.append((target, source))
        elif arg in ('-T', '--type'):
            i += 1
            current_type = argv[i].split(':', 1)[0].upper()
        elif arg in ('-t', '--list', '-v', '--verbose'):
            raise ValueError('listing is not supported by the boot helper')
        elif arg.startswith('-'):
            raise ValueError(f'unsupported zbi option {arg}')
        else:
            if base is not None:
                raise ValueError('only one input ZBI is supported')
            base = arg
        i += 1
    if not output or not base:
        raise SystemExit('usage: zbi.py -o OUTPUT INPUT -e target=source ... [-T CMDLINE -e TEXT]')
    merge(base, output, files, cmdline)


if __name__ == '__main__':
    main(sys.argv[1:])
