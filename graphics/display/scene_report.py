#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Correlate sampled SceneBoard, RS transaction and window-swap boundaries."""
import argparse
import re
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path


def report(lines, scene_pid, rs_pid, render_tid):
    swaps = []
    large = []
    transactions = defaultdict(list)
    for line_number, line in enumerate(lines, 1):
        swap = re.search(
            rf'FL_EGL_WINDOW pid={rs_pid} ms=(\d+) content n=(\d+) '
            rf'tid={render_tid} colors=(\d+) visible=(\d+)', line)
        if swap:
            swaps.append((line_number, *map(int, swap.groups())))
        if re.search(rf'FL_BINDER_LARGE receiver={rs_pid} from={scene_pid} bytes=\d+', line):
            large.append((line_number, int(re.search(r'bytes=(\d+)', line)[1])))
        tx = re.search(
            r'FL_RS_TX phase=([\w-]+) pid=(\d+) from=(\d+) scene=(\d+) '
            r'bytes=\d+ obj=\d+ rc=(-?\d+) why=[0-9a-f]+ n=(\d+) ms=(\d+)', line)
        if tx and int(tx[3]) == scene_pid and (tx[1] != 'dispatch' or int(tx[2]) == rs_pid):
            transactions[tx[1], int(tx[5])].append((line_number, int(tx[6]), int(tx[7])))
        phase = re.search(
            rf'FL_SCENE_HINT pid={scene_pid} tid=\d+ ms=(\d+) phase=(launcher-key|lockscreen-key)',
            line)
        if phase:
            print(f'L{line_number} scene={phase[2]} hint_ms={phase[1]}')
    if not swaps:
        raise ValueError('no swap samples for given pid and tid')
    print(f'RS thread {render_tid} swaps={len(swaps)} colored={sum(bool(row[3]) for row in swaps)}'
          f' first_ms={swaps[0][1]} last_ms={swaps[-1][1]}')
    positions = [row[0] for row in swaps]
    for line_number, size in large:
        index = bisect_left(positions, line_number)
        before = swaps[index - 1][2] if index else None
        after = swaps[index][2] if index < len(swaps) else None
        print(f'L{line_number} large_pre_delivery_bytes={size} adjacent_swaps={before}..{after}')
    if not transactions:
        print('No RS transport samples in capture.')
    for (phase, rc), rows in sorted(transactions.items()):
        print(f'RS {phase} rc={rc} samples={len(rows)} first=L{rows[0][0]} last=L{rows[-1][0]}'
              f' final_counter={rows[-1][1]} ms={rows[0][2]}..{rows[-1][2]}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--scene-pid', type=int, required=True)
    parser.add_argument('--rs-pid', type=int, required=True)
    parser.add_argument('--render-tid', type=int, required=True)
    args = parser.parse_args()
    with args.log.open(errors='replace') as lines:
        report(lines, args.scene_pid, args.rs_pid, args.render_tid)
