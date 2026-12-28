"""Pack a newly generated ext4 volume for the zero-filled liblinux ram0."""
from pathlib import Path
import struct
import sys


def pack(source, dest):
    with source.open('rb') as src, dest.open('wb') as out:
        size = source.stat().st_size
        if not size or size % 4096:
            raise ValueError('unaligned ext4 image')
        out.write(b'FLRAM001')
        for i in range(size // 4096):
            block = src.read(4096)
            if len(block) != 4096:
                raise ValueError('truncated ext4 image')
            if not i or block != bytes(4096):
                out.write(struct.pack('<Q', i))
                out.write(block)


if __name__ == '__main__':
    pack(Path(sys.argv[1]), Path(sys.argv[2]))
