"""Unaligned HCS 0.7 capability declarations for the virtual board's software OMX core."""
import struct


def _node(name, data):
    return b'\x01' + name.encode('ascii') + b'\0' + struct.pack('<I', len(data)) + data


def _value(value):
    if isinstance(value, str):
        return b'\x14' + value.encode('ascii') + b'\0'
    if isinstance(value, tuple):
        return b'\x04' + struct.pack('<H', len(value)) + b''.join(map(_value, value))
    # HDF GetBool reads CONFIG_BYTE. Do not promote small values to CONFIG_DWORD.
    if 0 <= value <= 255:
        return struct.pack('<BB', 0x10, value)
    return struct.pack('<BI', 0x12, value)


def _encoder(name, role, profiles):
    # With 16x16 blocks the frame bounds are 4x4 through 256x256 blocks.
    # No measured throughput, playback capabilities or vendor features claimed.
    fields = dict(
        role=role, type=1, name='OMX.flinux.video.encoder.' + name,
        supportProfiles=profiles, maxInst=1, isSoftwareCodec=1,
        canSwapWidthHeight=1, processModeMask=(1, 2), capsMask=(),
        minBitRate=1000, maxBitRate=100000000,
        minWidth=64, minHeight=64, maxWidth=4096, maxHeight=4096,
        widthAlignment=2, heightAlignment=2,
        minBlockCount=16, maxBlockCount=65536,
        minBlocksPerSecond=16, maxBlocksPerSecond=65536 * 60,
        blockSizeWidth=16, blockSizeHeight=16,
        # display_type.h PIXEL_FMT_YCBCR_420_P (I420) and _SP (NV12).
        supportPixelFmts=(28, 24), measuredFrameRate=(),
        bitRateMode=(1, 2) if name == "avc" else (1,), minFrameRate=1, maxFrameRate=60,
    )
    data = b''.join(b'\x02' + key.encode('ascii') + b'\0' + _value(value)
                    for key, value in fields.items())
    return _node('HDF_video_sw_enc_' + name + '_flinux', data)


def software_group():
    """Return a complete VideoSwEncoders node, without a file header or parent."""
    # Maximum OMX profile/level pairs, AVC Baseline L6.1 and HEVC Main L6.2.
    return _node('VideoSwEncoders', _encoder('avc', 1, (1, 0x40000)) +
                 _encoder('hevc', 2, (1, 0x1000000)))
