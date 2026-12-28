#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Account for observed software frames without reconstructing images or missing calls."""
import re
import sys
from collections import defaultdict
from pathlib import Path


def report(log):
    rows = defaultdict(list)
    pattern = (r'FL_EGL_WINDOW pid=(\d+) ms=(\d+) content n=(\d+) '
               r'tid=(\d+) colors=(\d+) visible=(\d+)')
    for m in re.finditer(pattern, log):
        pid, ms, n, tid, colors, visible = map(int, m.groups())
        if visible > colors:
            raise ValueError('impossible visible count')
        rows[pid, tid].append((n, ms, colors, visible))
    if not rows:
        raise ValueError('no content records')
    for (pid, tid), frames in sorted(rows.items()):
        lit = [n for n, _, colors, _ in frames if colors]
        visible = [n for n, _, _, count in frames if count]
        print(f'pid={pid} tid={tid} frames={len(frames)} ms={frames[0][1]}..{frames[-1][1]} '
              f'colored={len(lit)} visible={len(visible)} peak={max(x[3] for x in frames)} '
              f'first_visible={min(visible, default=None)}')
    for pid in sorted({k[0] for k in rows}):
        frames = [r[0] for k in rows if k[0] == pid for r in rows[k]]
        missing = set(range(1, max(frames)+1)) - set(frames)
        print(f'pid={pid} last={max(frames)} missing={len(missing)} '
              f'duplicates={len(frames)-len(set(frames))}')


if __name__ == '__main__':
    report((Path(sys.argv[1])/'fl-init.log').read_text(errors='replace'))
