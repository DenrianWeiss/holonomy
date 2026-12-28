#!/usr/bin/env python3
"""Correlate softpipe work and window swaps by process and thread in serial order."""
from collections import Counter, defaultdict
from pathlib import Path
import re
import sys

event = re.compile(
    r'FL_RASTER pid=(\d+) tid=(\d+) ms=(\d+) (draw|clear)=(\d+) fb=(\d+)x(\d+) '
    r'b=(\w+) count=(\d+) mask=(\w+) rgb=(\d+) a=(\d+) clip=([\d,]+) vp=([-\d,]+)'
    r'(?: fragments=(\d+) lit=(\d+) opaque=(\d+))?'
    r'(?: target=(\d+) tex0=(\d+) blend=([\d,]+) writes=(\d+) post=(\d+))?'
    r'|FL_EGL_WINDOW pid=(\d+) ms=(\d+) content n=(\d+) tid=(\d+) colors=(\d+) visible=(\d+)')


def analyze(log):
    pending = defaultdict(Counter)
    summary = defaultdict(Counter)
    seq = defaultdict(list)
    previous = {}
    for m in event.finditer(log):
        if m[1]:
            pid, tid, _, op, n, w, h, bind, count, mask, rgb, alpha, clip, vp = m.groups()[:14]
            seq[pid, op].append(int(n))
            row = pending[pid, tid]
            prior = previous.pop((pid, tid), None)
            if op == 'clear':
                row['colored-clear' if int(rgb) else 'black' if int(alpha) else 'transparent'] += 1
                continue
            x, y, right, bottom = map(int, clip.split(','))
            vx, vy, sx, sy = map(int, vp.split(','))
            row['draw'] += 1
            if m[15] is not None:
                frags, lit, opaque = map(int, m.groups()[14:17])
                if max(lit, opaque) > frags:
                    raise ValueError('inconsistent fragment counts')
                row['fragment-samples'] += 1
                row['shaded'] += frags
                row['positive-rgb'] += lit
                row['opaque'] += opaque
                row['no-fragments'] += frags == 0
                row['draws-with-color'] += lit > 0
            if m[18] is not None:
                target, source, blend, writes, post = m.groups()[17:22]
                writes, post = int(writes), int(post)
                if post > writes:
                    raise ValueError('inconsistent tile writes')
                row['tile-writes'] += writes
                row['tile-positive-rgb'] += post
                row['blended-draws'] += blend.split(',')[0] == '1'
                if prior and prior[0] + 1 == int(n) and prior[2] and writes and not post:
                    if prior[1] == target and target != '0':
                        row['same-target-color-then-black'] += 1
                    if prior[1] == source and source != '0':
                        row['prior-target-bound-at-zero'] += 1
                previous[pid, tid] = (int(n), target, post)
            if not int(mask, 16) & 7:
                row['rgb-masked'] += 1
            if x >= right or y >= bottom:
                row['empty-clip'] += 1
            elif (x, y, right, bottom) != (0, 0, int(w), int(h)):
                row['partial-clip'] += 1
            if sx == 0 or sy == 0:
                row['zero-rounded-scale'] += 1
        else:
            pid, ms, frame, tid, colors, visible = m.groups()[22:]
            previous.pop((pid, tid), None)
            row = pending.pop((pid, tid), Counter())
            totals = summary[pid, tid]
            totals.update(row)
            totals['swaps'] += 1
            totals['visible'] += int(visible) > 0
            if not row:
                totals['no-observed-work'] += 1
            elif not row['draw']:
                totals['clear-only'] += 1
    return summary, seq


texture_event = re.compile(
    r'FL_RASTER_TEX pid=(\d+) tid=(\d+) draw=(\d+) reads=(\d+) rgb=(\d+) '
    r'opaque=(\d+) src=(\d+) mixed=([01]) slots=([\da-f]+)')


def black_transitions(log):
    """Adjacent draws within a thread's frame with color followed by zero RGB writes."""
    textures = {}
    for m in texture_event.finditer(log):
        pid, tid, draw, reads, rgb, opacity, source, mixed, slots = m.groups()
        if max(int(rgb), int(opacity)) > int(reads):
            raise ValueError('inconsistent texture sample counts')
        textures[pid, tid, draw] = (reads, rgb, opacity, source, mixed, slots)

    previous = {}
    last_draw = {}
    for m in event.finditer(log):
        if not m[1]:
            pid, _, _, tid, _, _ = m.groups()[22:]
            previous.pop((pid, tid), None)
            continue
        pid, tid, ms, op, draw, w, h, *_ = m.groups()[:14]
        if op == 'draw':
            number = int(draw)
            if last_draw.get(pid, number - 1) + 1 != number:
                previous = {key: value for key, value in previous.items() if key[0] != pid}
            last_draw[pid] = number
        if m[18] is None:
            previous = {key: value for key, value in previous.items() if key[0] != pid}
            continue
        target, source, blend, writes, post = m.groups()[17:22]
        if op == 'clear':
            for key, (_, _, prior_target, _, _) in tuple(previous.items()):
                if key[0] == pid and (key[1] == tid or prior_target == target):
                    del previous[key]
            continue
        prior = previous.get((pid, tid))
        current = (draw, ms, target, int(writes), int(post))
        for key, (_, _, other_target, _, _) in tuple(previous.items()):
            if key[0] == pid and key[1] != tid and target == other_target:
                del previous[key]
        previous[pid, tid] = current
        if not prior or not prior[4] or not current[3] or current[4]:
            continue
        matched = textures.get((pid, tid, draw))
        same_target = prior[2] == target and target != '0'
        prior_sampled = bool(matched and int(matched[0]) and matched[3] == prior[2] and
                             matched[3] != '0' and matched[4] == '0')
        if not same_target and not prior_sampled and (source != prior[2] or source == '0'):
            continue
        yield (pid, tid, prior, current, w, h, same_target, source, blend, prior_sampled, matched)


def print_transitions(log, limit=12):
    for index, row in enumerate(black_transitions(log)):
        if index >= limit:
            break
        pid, tid, prior, current, w, h, same_target, bound, blend, prior_sampled, sample = row
        draw, ms, target, writes, _ = current
        detail = f' tex0={bound} blend={blend}'
        if sample:
            reads, rgb, opaque, source, mixed, slots = sample
            detail += (f' sampled={source} mixed={mixed} slots={slots} reads={reads} '
                       f'sample_rgb={rgb} sample_opaque={opaque} prior_sampled={int(prior_sampled)}')
        print(f'pid={pid} tid={tid} ms={ms} draws={prior[0]}..{draw} target={prior[2]}..{target}'
              f' same={int(same_target)} fb={w}x{h} prior_rgb={prior[4]} zero_rgb_writes={writes}'
              + detail)


if __name__ == '__main__':
    log = (Path(sys.argv[1]) / 'fl-init.log').read_text(errors='replace')
    rows, seq = analyze(log)
    if not rows or not seq:
        sys.exit('missing raster or swap trace')
    for key, values in sorted(seq.items()):
        print(*key, 'observed', len(values), 'last', max(values),
              'gaps', max(values) - len(set(values)), 'duplicates', len(values) - len(set(values)))
    for key, counts in sorted(rows.items()):
        print(*key, dict(counts))
    print_transitions(log)
