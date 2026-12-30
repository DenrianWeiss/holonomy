"""Capture or click a verified coordinate in a private interactive QEMU run."""
import argparse
import json
from pathlib import Path
import socket
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument('capture', type=Path)
action = parser.add_mutually_exclusive_group()
action.add_argument('--move', nargs=2, type=int, metavar=('DX', 'DY'))
action.add_argument('--left', action='store_true', help='click at the current pointer location')
action.add_argument('--click', nargs=2, type=int, metavar=('X', 'Y'))
action.add_argument('--key', choices=('tab','ret','spc','right','down','esc','backspace'))
action.add_argument('--chord', nargs='+', metavar='QCODE', help='press a combination, e.g. ctrl l')
action.add_argument('--keys', nargs='+', metavar='QCODE')
action.add_argument('--type', dest='text', metavar='ASCII')
parser.add_argument('--touch', action='store_true')
parser.add_argument('--touch-ms', type=int, help='touch hold duration in milliseconds (default 250)')
parser.add_argument('--swipe-to', nargs=2, type=int, metavar=('X','Y'),
                    help='drag from --touch --click X Y to this point before releasing')
parser.add_argument('--swipe-hz', type=int, choices=range(1,121), metavar='1..120',
                    help='pace a continuous drag at this input rate (default 16 steps total)')
parser.add_argument('--devices', action='store_true')
args = parser.parse_args()
if args.swipe_hz and not args.swipe_to:
    parser.error('--swipe-hz requires --swipe-to')
if args.swipe_to and not args.touch:
    parser.error('--swipe-to requires --touch --click X Y')
if args.touch and not args.click:
    parser.error('--touch requires --click X Y')
if args.touch_ms is not None and (not args.touch or not 1 <= args.touch_ms <= 5000):
    parser.error('--touch-ms requires --touch and a value from 1 to 5000')
root = args.capture.resolve()
sock = socket.socket(socket.AF_UNIX)
sock.settimeout(6)
sock.connect(str(root / 'interactive.sock'))
stream = sock.makefile('rb')
assert 'QMP' in json.loads(stream.readline())

def qmp(name, **kw):
    sock.sendall(json.dumps({'execute': name, 'arguments': kw}).encode() + b'\n')
    while True:
        response = json.loads(stream.readline())
        if 'error' in response:
            raise RuntimeError(response['error'])
        if 'return' in response:
            return response['return']

def capture():
    path = root / ('guide-%d.png' % time.time_ns())
    qmp('screendump', filename=str(path), format='png')
    header = path.read_bytes()[:24]
    if header[:8] != b'\x89PNG\r\n\x1a\n':
        raise RuntimeError('Missing scanout')
    print(path)
    return int.from_bytes(header[16:20], 'big'), int.from_bytes(header[20:24], 'big')

def left():
    for down in (True, False):
        qmp('input-send-event', events=[{'type':'btn','data':{'button':'left','down':down}}])
        time.sleep(.12)

qmp('qmp_capabilities')
log_path = root / 'fl-init.log'
log_off = log_path.stat().st_size if log_path.exists() else 0
if args.devices:
    print(qmp('query-mice'))
w, h = capture()
if args.move or args.left:
    if args.move:
        if not any(m['current'] and not m['absolute'] for m in qmp('query-mice')):
            parser.error('relative pointer is not active')
        if not all(-32767 <= v <= 32767 for v in args.move):
            parser.error('relative motion exceeds one sample')
        qmp('input-send-event', events=[{'type':'rel','data':{'axis':axis,'value':v}}
                                        for axis,v in zip(('x','y'), args.move)])
    else:
        left()
    time.sleep(1.5)
    capture()
elif args.key:
    qmp('send-key',keys=[{'type':'qcode','data':args.key}])
    time.sleep(1.5)
    capture()
elif args.chord:
    qmp('send-key', keys=[{'type':'qcode','data':code} for code in args.chord], **{'hold-time': 80})
    time.sleep(.5)
    capture()
elif args.keys:
    for code in args.keys:
        qmp('send-key', keys=[{'type':'qcode','data':code}], **{'hold-time': 40})
        time.sleep(.08)
    time.sleep(2)
    capture()
elif args.text is not None:
    # Validate before sending the first key. Key codes target a US layout.
    punctuation = {' ': 'spc', '.': 'dot', '/': 'slash', ':': 'semicolon',
                   '-': 'minus', '_': 'minus', '=': 'equal'}
    if any(not (ch.isascii() and ch.isalnum()) and ch not in punctuation for ch in args.text):
        parser.error('unsupported character for keyboard input')
    for ch in args.text:
        codes = ['shift'] if ch in ':_' or ch.isupper() else []
        codes.append(punctuation.get(ch, ch.lower()))
        qmp('send-key', keys=[{'type': 'qcode', 'data': code} for code in codes], **{'hold-time': 40})
        time.sleep(.08)
    time.sleep(2)
    capture()
elif args.click:
    x, y = args.click
    if not (0 <= x < w and 0 <= y < h):
        parser.error('outside scanout')
    if args.touch:
        if args.swipe_to and not (0 <= args.swipe_to[0] < w and 0 <= args.swipe_to[1] < h):
            parser.error('swipe ends outside scanout')
        tid = int(time.time_ns() // 1000000) % 30000 + 100
        def mt(kind, axis='x', value=0):
            return {'type':'mtt', 'data':{'type':kind,'axis':axis,'value':value,
                    'slot':0,'tracking-id':-1 if kind == 'end' else tid}}
        qmp('input-send-event', events=[mt('end'), {'type':'btn','data':{'button':'touch','down':False}}])
        time.sleep(.1)
        qmp('input-send-event', events=[mt('begin'), mt('data','x', round(x*32767/(w-1))),
                                         mt('data','y', round(y*32767/(h-1)))])
        time.sleep(.05)
        qmp('input-send-event', events=[{'type':'btn','data':{'button':'touch','down':True}}])
        if args.swipe_to:
            ex, ey = args.swipe_to
            duration = (args.touch_ms or 480) / 1000
            steps = max(1, round(args.swipe_hz * duration)) if args.swipe_hz else 16
            origin = time.monotonic()
            for i in range(1, steps + 1):
                time.sleep(max(0, origin + i * duration / steps - time.monotonic())
                           if args.swipe_hz else duration / steps)
                px, py = x+(ex-x)*i/steps, y+(ey-y)*i/steps
                qmp('input-send-event', events=[mt('data','x',round(px*32767/(w-1))),
                                                mt('data','y',round(py*32767/(h-1)))])
            time.sleep(.14)
        else:
            time.sleep((args.touch_ms or 250) / 1000)
        qmp('input-send-event', events=[mt('end'),{'type':'btn','data':{'button':'touch','down':False}}])
    else:
        if not any(m['current'] and m['absolute'] for m in qmp('query-mice')):
            parser.error('use --touch with --click X Y on a relative mouse system')
        qmp('input-send-event', events=[{'type':'abs','data':{'axis':axis,'value':round(32767*v/(n-1))}}
                                        for axis,v,n in [('x',x,w),('y',y,h)]])
        left()
    time.sleep(1.5)
    capture()

if log_path.exists():
    with log_path.open('rb') as f:
        end = f.seek(0, 2)
        start = max(log_off, end - 4 * 1024 * 1024)
        f.seek(start)
        chunk = f.read().decode('utf-8', 'replace')
    tags = ('FL_GUIDE_', 'FL_UIEXT_', 'FL_AMS_', 'FL_ABILITY_', 'FL_EXEC', 'FL_ARGS')
    hits = [line for line in chunk.splitlines() if line.startswith('[') and any(t in line for t in tags)]
    if hits:
        print('[guide-log]', *hits[-30:], sep='\n  ', file=sys.stderr)
