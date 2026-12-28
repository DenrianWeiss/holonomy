#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check sampled online presentation beyond the old frame-26 failure."""
import re
import sys
from pathlib import Path
from check_first_present import check


def stream(log):
    check(log)
    if re.search(r'FL_(?:DISP_ERR [^\n]*cmdlist=1|FB present rc=-|CMD_WORK_INPUT count=0\b)', log):
        raise ValueError('command list, scanout or empty input failure')
    released = re.findall(r'FL_FB complete n=(\d+) scene=\d+ id=[0-9a-f]+ released=(\d+)', log)
    samples = {int(n) for n, ok in released if ok == '1'}
    if len(samples) != len(released) or not {1,2,4,8,16,32} <= samples:
        raise ValueError('missing, repeated or failed sampled scene releases')
    forced = set(re.findall(r'FL_SMQ_MODE n=(\d+) display=0 commit_path=1 force=1', log))
    commits = re.findall(r'FL_SMQ_COMMIT n=(\d+) rc=(-?\d+) ', log)
    success = set()
    for n, rc in commits:
        if n in forced:
            if rc != '0':
                raise ValueError(f'failed forced submission n={n}')
            success.add(n)
    if len(success) < 32:
        raise ValueError('fewer than 32 successful forced submission samples')
    print(f'PASS {len(success)} sampled forced commits, scene release through frame {max(samples)}')


if __name__ == '__main__':
    stream((Path(sys.argv[1])/'fl-init.log').read_text(errors='replace'))
