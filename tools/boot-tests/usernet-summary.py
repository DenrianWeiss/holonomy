"""Count live guest-initiated TCP sessions without logging addresses or payloads."""
import ipaddress
import json
from pathlib import Path
import socket


def summarize(table):
    if 'Source Address' not in table or 'Dest. Address' not in table:
        raise ValueError('Unexpected QEMU usernet table')
    established = public = web = unparsed = benchmark_web = 0
    benchmark = ipaddress.ip_network('198.18.0.0/15')
    for line in table.splitlines():
        fields = line.split()
        if not fields or fields[0] != 'TCP[ESTABLISHED]':
            continue
        try:
            source = ipaddress.ip_address(fields[2])
            dest = ipaddress.ip_address(fields[4])
            port = int(fields[5])
        except (ValueError, IndexError):
            unparsed += 1
            continue
        established += 1
        if source.is_private and dest in benchmark and port in (80, 443):
            benchmark_web += 1
        if source.is_private and dest.is_global and not dest.is_multicast:
            public += 1
            web += port in (80, 443)
    return dict(established=established, public=public, web=web,
                benchmark_web=benchmark_web, unparsed=unparsed)


def query(run, link=None):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(run / 'interactive.sock'))
        with sock.makefile('rb') as stream:
            if 'QMP' not in json.loads(stream.readline()):
                raise ValueError('Missing QMP greeting')
            commands = [{'execute': 'qmp_capabilities'}]
            if link is not None:
                commands.append({'execute': 'set_link', 'arguments': {'name': 'flnet', 'up': link}})
            commands.append({'execute': 'human-monitor-command',
                             'arguments': {'command-line': 'info usernet'}})
            for cmd in commands:
                sock.sendall(json.dumps(cmd).encode() + b'\n')
                while True:
                    response = json.loads(stream.readline())
                    if 'error' in response:
                        raise ValueError('QMP usernet query failed')
                    if 'return' in response:
                        break
            return summarize(response['return'])


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('--link', choices=('up', 'down'))
    args = parser.parse_args()
    print(json.dumps(query(args.run, None if args.link is None else args.link == 'up')))
