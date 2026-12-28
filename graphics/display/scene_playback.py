#!/usr/bin/env python3
"""Join sampled RenderService transactions, playback, raster operations and swaps."""
from collections import defaultdict
from pathlib import Path
import argparse
import re

record = re.compile(r'\b(FL_RS_(?:PLAYBACK|CACHE|CMD|RECORDING)|FL_DRAW_CONTEXT|FL_RASTER|FL_EGL_WINDOW) ([^\r\n]+)')
field = re.compile(r'(?:^| )([A-Za-z0-9_]+)=([^\s]+)')


def collect(lines):
    contexts = {}
    drawables = defaultdict(list)
    nodes = defaultdict(list)
    events = []
    for line in lines:
        for match in record.finditer(line):
            name = match[1]
            values = dict(field.findall(match[2].split('FL_', 1)[0]))
            if name == 'FL_DRAW_CONTEXT':
                if all(k in values for k in ('tid', 'kind', 'seq', 'n')):
                    contexts[values['tid'], values['kind'], values['seq']] = values
            elif name in ('FL_RS_PLAYBACK', 'FL_RS_CACHE'):
                if all(k in values for k in ('tid', 'kind', 'n', 'id')):
                    drawables[values['tid'], values['kind'], values['n']].append(values)
            elif name in ('FL_RS_CMD', 'FL_RS_RECORDING'):
                if 'node' in values:
                    nodes[values['node']].append(values)
                if values.get('op') in ('add-child', 'remove-child') and 'detail' in values:
                    nodes[values['detail']].append(values)
            elif name == 'FL_RASTER' and 'tid' in values and 'target' in values:
                kind = '1' if 'draw' in values else '0'
                serial = values.get('draw', values.get('clear'))
                if serial:
                    events.append(((values['tid'], kind, serial), values))
            elif name == 'FL_EGL_WINDOW' and 'visible' in values and all(k in values for k in ('tid', 'n')):
                events.append(((values['tid'], '2', values['n']), values))
    return contexts, drawables, nodes, events


def summarize(contexts, drawables, nodes, events, minimum, limit):
    history = defaultdict(list)
    previous = {}
    for key, row in events:
        tid, kind, serial = key
        ms = int(row.get('ms', '0'))
        context = contexts.get(key, {})
        playback = drawables.get((tid, kind, context.get('n')), [])
        if kind != '2':
            work = history[tid]
            work.append((key, row, playback))
            # One window frame can contain many ops. Limit incomplete history.
            if len(work) > 1024:
                del work[:512]
            continue
        frame = history.pop(tid, [])
        prev = previous.get(tid)
        previous[tid] = row
        if ms < minimum or row['visible'] != '0':
            continue
        main = [i for i, (_, values, _) in enumerate(frame)
                if values.get('fb') == '1024x600' and int(values.get('post', '0')) > 0]
        if not main and (prev is None or prev['visible'] == '0'):
            continue
        start = main[-1] if main else 0
        scope = frame[start:]
        print(f"tid={tid} ms={ms} swap={serial} visible=0"
              f" prior_swap_visible={prev['visible'] if prev else '?'} "
              f"logged_work={len(frame)}")
        for (tid, kind, seq), event, stages in scope:
            label = 'draw' if kind == '1' else 'clear'
            print(f"  {label}={seq} ms={event.get('ms', '?')} fb={event.get('fb', '?')}"
                  f" target={event.get('target', '?')} post={event.get('post', '?')}"
                  f" alpha={event.get('clear_a_bits', '?')} shaded={event.get('fragments', '?')}")
            for stage in stages:
                ident = stage['id']
                print(f"    node={ident} stage={stage.get('stage', 'cache')}"
                      f" owner={stage.get('owner', '?')} load={stage.get('load', '?')}"
                      f" alpha={stage.get('alpha', '?')}")
                for tx in nodes.get(ident, ())[-5:]:
                    print(f"      from={tx.get('from', '?')} op={tx.get('op', 'draw-list')}"
                          f" ms={tx.get('ms', '?')} black={tx.get('black', '?')}"
                          f" transparent={tx.get('transparent', '?')}")
        limit -= 1
        if limit == 0:
            return


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--from-ms', type=int, default=0)
    parser.add_argument('--limit', type=int, default=12)
    args = parser.parse_args()
    if args.limit < 1:
        parser.error('--limit must be positive')
    with args.log.open(errors='replace') as source:
        summarize(*collect(source), args.from_ms, args.limit)
