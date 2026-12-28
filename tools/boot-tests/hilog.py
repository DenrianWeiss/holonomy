"""Seal an optional HiLog observer selection into bootfs before guest startup."""
from pathlib import Path
import re
import struct


def hilog_config(argv):
    options = {}
    for key in ('--hilog', '--hilog-service', '--hilog-domain'):
        if key not in argv:
            continue
        i = argv.index(key)
        if (argv.count(key) != 1 or i + 1 == len(argv) or argv[i + 1].startswith('--')
                or argv[1] != 'fl-init'):
            raise ValueError(f'{key} requires fl-init and one value')
        options[key] = argv[i + 1]
        del argv[i:i+2]
    if not options:
        return None
    levels = {'off': 0, 'debug': 3, 'info': 4, 'warn': 5, 'error': 6, 'fatal': 7}
    level = options.get('--hilog', 'error')
    if level not in levels or (level == 'off' and len(options) != 1):
        raise ValueError('--hilog expects off alone, or debug, info, warn, error, fatal')
    service = 0
    if '--hilog-service' in options:
        src = Path(__file__).resolve().parents[1] / 'fuchsia-extension/hilog-services.inc'
        names = re.findall(r'^FL_SERVICE\(([a-z_0-9]+)\)$', src.read_text(), re.MULTILINE)
        if options['--hilog-service'] not in names:
            raise ValueError('--hilog-service expects one of ' + ', '.join(names))
        service = names.index(options['--hilog-service']) + 1
    domain = options.get('--hilog-domain', '0')
    if not re.fullmatch(r'0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10}', domain):
        raise ValueError('--hilog-domain expects a uint32 decimal or hexadecimal value')
    domain = int(domain, 16 if domain.lower().startswith('0x') else 10)
    if domain > 0xffffffff:
        raise ValueError('--hilog-domain exceeds uint32')
    return struct.pack('<4sBBBBI', b'HLG1', levels[level], service,
                       '--hilog-domain' in options, 0, domain)
