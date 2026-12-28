#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate the actual two-stage HDI 1.5 first frame, independent of guest readiness."""
import re
import sys
from pathlib import Path


def check(log):
    def event(pattern):
        nonlocal tail
        match = re.search(r'FL_'+pattern, tail)
        if not match:
            raise ValueError('missing or out of order: '+pattern)
        tail = tail[match.end():]
        return match
    tail = log.split('FL_SMQ_CURSOR reply=0 n=3 ', 1)[0]
    for side in (0,1):
        event(rf'SMQ_INIT reply={side} peer=\d+ size=135168 available=1 ring=131100')
    first = event(r'SMQ_CURSOR reply=0 n=1 read=0 write=(\d+) gap=0 unknown=0')
    words = int(first[1])
    request = event(rf'SMQ reply=0 n=1 rc=0 words={words} sections=\d+ first=83 last=82 mask=([0-9a-f]+) ')
    mask = int(request[1],16)
    for tag in (69,70,71,76):
        if not mask & (1 << (tag-64)):
            raise ValueError(f'missing initial tag {tag}')
    event(r'SMQ_MODE n=1 display=0 commit_path=1 force=0')
    event(r'SMQ_INPUT n=1 count=1 tag=76 valid=1 cached=0 .*?dma=1 iova=1')
    layer = event(r'SMQ_LAYER n=1 display=0 layer=(\d+) sequence=')
    event(r'SMQ_CURSOR reply=1 n=1 read=0 write=13 gap=0 unknown=0')
    event(r'SMQ reply=1 n=1 rc=0 words=13 .*?parcel_valid=1 parcel=13 ')
    event(r'SMQ_FIELDS n=1 display=0 flush=[01] changed=1\b')
    event(r'SMQ_COMMIT n=1 rc=-1 fence_ref=0 bytes=44')
    event(rf'SMQ_CURSOR reply=0 n=2 read={words} write=\d+ gap=0 unknown=0')
    event(r'SMQ_MODE n=2 display=0 commit_path=1 force=1')
    event(r'SMQ_INPUT n=2 count=1 tag=65 valid=1 cached=0 .*?dma=1 iova=1')
    event(r'SMQ_LAYOUT n=2 w=1024 h=600 stride=4096 size=2457600 ')
    event(r'FB present rc=0 virtual=0')
    event(r'SMQ_CURSOR reply=1 n=2 read=13 write=\d+ gap=0 unknown=0')
    event(r'SMQ reply=1 n=2 rc=0 words=11 .*?parcel_valid=1 parcel=11 ')
    event(r'SMQ_COMMIT n=2 rc=0 fence_ref=[01] bytes=36')
    print(f'PASS first present: {words} words, layer {layer[1]}, composition change, client buffer, online commit')


if __name__=='__main__':
    check((Path(sys.argv[1])/'fl-init.log').read_text(errors='replace'))
