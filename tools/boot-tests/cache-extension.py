"""Select the AbilityMS cache policy in a private FLROM002 profile."""
from pathlib import Path
import argparse
import stat
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / 'egl-driver'), str(root / 'update-loader')]
from assemble import entry, header, read_index
from drivers import entries, chunks

PARAM = '/system/etc/param/appfwk.para'
OLD = b'const.sys.abilityms.cache_extension = 260'


def derive(source, target, experimental=False):
    if target.exists() or target.is_symlink():
        raise FileExistsError(target)
    archive = 'harmony.root'
    data = bytearray((source / archive).read_bytes())
    records, _, _ = read_index(data)
    name = PARAM.encode()
    _, _, mode, _ = records[name]
    if not stat.S_ISREG(mode):
        raise ValueError(PARAM)
    original = b''.join(chunks(source, *dict(entries(source, archive))[PARAM]))
    # Caching all DataShare extensions changes SceneBoard startup behavior.
    # Accept only the exact shipped or r99 assignment. Preserve other parameters.
    key = OLD.partition(b'=')[0].strip()
    assignments = [line for line in original.splitlines() if line.partition(b'=')[0].strip() == key]
    cached = OLD + b';5'
    if assignments not in ([OLD], [cached]):
        raise ValueError('Unexpected cache list')
    changed = b''.join((cached if experimental else OLD) + line[len(assignments[0]):]
                       if line.rstrip(b'\r\n') == assignments[0] else line
                       for line in original.splitlines(keepends=True))
    offset = len(data)
    data.extend(changed)
    slot = header.size + list(records).index(name) * entry.size
    entry.pack_into(data, slot, name, offset, len(changed), mode, 0)
    records[name] = (offset, len(changed), mode, 0)
    if read_index(data)[0] != records:
        raise ValueError('Unexpected index changes')
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        run = Path(temp) / 'run'
        run.mkdir()
        (run / archive).write_bytes(data)
        for path in ['harmony.ram', *(f'pages{i}.img' for i in range(4))]:
            (run / path).symlink_to((source / path).resolve(strict=True))
        if b''.join(chunks(run, *dict(entries(run, archive))[PARAM])) != changed:
            raise ValueError('Parameter readback failed')
        run.rename(target)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('target', type=Path)
    parser.add_argument('--datashare', '--experimental-datashare', dest='experimental_datashare', action='store_true',
                        help='cache DataShare extensions as well as type 260')
    args = parser.parse_args()
    derive(args.source, args.target, args.experimental_datashare)
