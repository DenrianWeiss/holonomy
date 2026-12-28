"""Size the volatile install and private volumes from the selected OTA package set."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'update-loader'))
from drivers import entries

MIB = 1 << 20


def bundle_slots(count):
    # Public installs publish both staged and final files plus sidecars.
    # Budget four entries per package, independently of ext4 byte capacity.
    if count < 0:
        raise ValueError('negative package count')
    return min(65536, max(1024, (4 * count + 255) // 256 * 256))


def private_blocks(count, install_blocks):
    """Size a sparse, encrypt-capable ram1 in 4 KiB blocks, without key material."""
    if count < 0 or install_blocks < 8192:
        raise ValueError('invalid package count or ramdisk capacity')
    # Cold installs of the 433-package OTA reached 13,312 workspace slots.
    # Allow 64 objects/package at two blocks each, plus 32 MiB for ext4
    # metadata and journal. Standalone probes use just the 32 MiB base.
    # Both brd disks share rd_size. Cap private data at 512 MiB so that
    # even a fully dirty disk plus a second copy in page cache costs <=1 GiB.
    blocks = 8192 + count * 64 * 2
    return min(install_blocks, 512 * MIB // 4096, (blocks + 4095) // 4096 * 4096)


def layout(largest, package_bytes=0, package_count=0):
    if largest < 0 or package_bytes < 0:
        raise ValueError('negative length')
    # Leave room for the ext4 journal, reserved blocks, Merkle trees and
    # smaller concurrent installs. Runtime statfs and writes remain decisive.
    probe = max(largest, 64 * MIB + 37)
    # The native install service retains sealed generations across the cold
    # install. A single-file probe has a separate, smaller working set.
    blocks = (max(probe, package_bytes) + 4095) // 4096
    blocks += (blocks + 3) // 4 + 8192
    blocks = (blocks + 4095) // 4096 * 4096
    # The PAL maps a demand-paged VMO. Allow both ramdisks to fill while
    # leaving room for page cache and kernel working space.
    private = private_blocks(package_count, blocks)
    ram = max(640 * MIB, 384 * MIB + 2 * (blocks + private) * 4096)
    # ARM64 liblinux 7.0 CONFIG_LIBLINUX_KMAP_BITS=37. The PAL also checks
    # the live pool bounds supplied by the kernel at startup.
    if ram > 1 << 37:
        raise ValueError('volume exceeds the ARM64 liblinux linear map')
    return probe, blocks, ram


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('base', type=Path)
    parser.add_argument('--probe', action='store_true')
    args = parser.parse_args()
    base = args.base
    packages = [record[2] for path, record in entries(base, 'harmony.root')
                if path.lower().endswith(('.hap', '.hsp', '.hqf'))] if (base / 'harmony.root').exists() else []
    if not packages:
        print('No OTA packages indexed, using standalone volume probe sizing', file=sys.stderr)
    count = 0 if args.probe else len(packages)
    probe, blocks, ram = layout(max(packages, default=0), 0 if args.probe else sum(packages), count)
    print('#define HUB_BUNDLE_INITIAL', bundle_slots(len(packages)))
    print('#define FL_PROBE_BYTES', probe)
    print('#define FL_VOLUME_BLOCKS', blocks)
    print('#define FL_PRIVATE_BLOCKS', private_blocks(count, blocks))
    print('#define FL_GUEST_BYTES', ram)
