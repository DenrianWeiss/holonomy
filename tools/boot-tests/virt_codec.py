"""QEMU board bindings for OpenHarmony CodecComponentConfig::GetGroupCapabilities.

Keep the original OMX list. The HDI enumerator checks devPath with access(F_OK)
and can use real hardware if the corresponding device is attached. HCB v0.7
is unaligned on KirinX90. Reject unknown encodings and absolute node references
instead of shifting their targets. Never rewrite the OTA in place.
"""
import struct

HDF_CONFIG = '/chip_prod/etc/hdfconfig/hdf_default.hcb'
DEVICES = {
    b'VideoHwDecoders': (b'OMX.hisi.video.decoder.', b'/dev/vcodec_vdec'),
    b'VideoHwEncoders': (b'OMX.hisi.video.encoder.', b'/dev/vcodec_venc'),
}


def board_codecs(blob, software=False):
    if len(blob) < 20 or len(blob) > 1024 * 1024:
        raise ValueError('invalid HCB length')
    magic, major, minor, checksum, length = struct.unpack_from('<5I', blob)
    if (magic, major, minor, checksum) != (0xa00aa00a, 0, 7, 0) or length != len(blob) - 20:
        raise ValueError('unsupported HCB header')

    def string(pos, end):
        stop = blob.index(b'\0', pos, end)
        return blob[pos:stop], stop + 1

    def value(pos, end, array=False):
        if pos >= end:
            raise ValueError('truncated HCB field')
        tag = blob[pos]
        pos += 1
        if 16 <= tag <= 19:
            pos += 1 << (tag - 16)
        elif tag == 20:
            return string(pos, end)
        elif tag == 4 and not array and pos + 2 <= end:
            count = int.from_bytes(blob[pos:pos+2], 'little')
            pos += 2
            for _ in range(count):
                _, pos = value(pos, end, True)
        else:
            raise ValueError(f'unsupported HCB value {tag}')
        if pos > end:
            raise ValueError('HCB value crosses node')
        return None, pos

    def node(start, limit, ancestors):
        if start >= limit or blob[start] != 1 or len(ancestors) > 64:
            raise ValueError('invalid HCB node')
        name, head = string(start + 1, limit)
        pos = head + 4
        end = pos + int.from_bytes(blob[head:pos], 'little')
        if end > limit:
            raise ValueError('truncated HCB node')
        data = bytearray()
        fields = {}
        groups = set()
        while pos < end:
            if blob[pos] == 1:
                groups.add(string(pos + 1, end)[0])
                child, pos = node(pos, end, ancestors + (name,))
                data.extend(child)
            elif blob[pos] == 2:
                row = pos
                key, pos = string(pos + 1, end)
                fields[key], pos = value(pos, end)
                data.extend(blob[row:pos])
            else:
                raise ValueError('unknown HCB member')
        if (ancestors[:2] == (b'root', b'codec_config') and len(ancestors) == 3
                and ancestors[2] in DEVICES and b'devPath' not in fields):
            prefix, path = DEVICES[ancestors[2]]
            if (fields.get(b'name') or b'').startswith(prefix):
                data.extend(b'\x02devPath\0\x14' + path + b'\0')
        if software and ancestors == (b'root', b'codec_config') and name == b'VideoSwEncoders' and not data:
            from virt_soft_encoders import software_group
            return software_group(), end
        if software and ancestors == (b'root',) and name == b'codec_config' and (
                fields.get(b'match_attr') == b'media_codec_capabilities'):
            from virt_soft_encoders import software_group
            if b'VideoSwEncoders' not in groups:
                data.extend(software_group())
            elif software_group() not in data:
                raise ValueError('board already has a software encoder group')
        return blob[start:head] + struct.pack('<I', len(data)) + data, end

    payload, end = node(20, len(blob), ())
    if end != len(blob):
        raise ValueError('trailing HCB bytes')
    return blob[:16] + struct.pack('<I', len(payload)) + payload


def codec_image(source, library, target):
    """Create a private index, preserving original disk extents and hardware core."""
    from assemble import header, entry, read_index
    from index_io import chunks
    import stat
    data = (source / 'harmony.root').read_bytes()
    rows, end, epoch = read_index(data)
    hcb = HDF_CONFIG.encode()
    # ComponentMgr::AddVendorComponent has exactly two OMX loader slots.
    # Only populate the absent second slot. The first remains the vendor core.
    parent = b'/vendor/lib64/passthrough/indirect'
    key = parent + b'/libomx_audio_codec.z.so'
    if key in rows or not stat.S_ISDIR(rows[parent][2]) or len(rows) >= 131072:
        raise ValueError('cannot install extra OMX core on this board')
    pos, size, mode, ranges = rows[hcb]
    hdf = b''.join(chunks(source, data, pos, size, ranges))
    core = library.read_bytes()
    if core[:6] != b'\x7fELF\x02\x01' or core[16:20] != b'\x03\x00\xb7\x00':
        raise ValueError('expected an AArch64 OHOS shared object')
    additions = {hcb: (board_codecs(hdf, software=True), mode), key: (core, 0o100644)}
    shift = 4096
    image = bytearray(end + shift)
    image.extend(data[end:])
    records = {k: (p+shift, s, m, r) for k, (p,s,m,r) in rows.items()}
    for k, (payload, permissions) in additions.items():
        image.extend(bytes(-len(image) % 4096))
        records[k] = (len(image), len(payload), permissions, 0)
        image.extend(payload)
    header.pack_into(image, 0, b'FLROM002', len(records), epoch)
    for i, k in enumerate(sorted(records)):
        entry.pack_into(image, header.size + i*entry.size, k, *records[k])
    if read_index(image)[0] != records or image[end+shift:len(data)+shift] != data[end:]:
        raise ValueError('failed OMX board index integrity check')
    target.write_bytes(image)
