"""Correlate Guide player, SceneBoard, RenderService and sampled EGL content.

Read one fl-init.log per run. All times are guest milliseconds. Missing trace
records are unknown, including data after per-process trace limits.
"""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import json
import re


def analyze(lines):
    scene = defaultdict(dict)
    ams = Counter()
    settings = defaultdict(dict)
    boards = set()
    states = defaultdict(list)
    surfaces = {}
    imports = defaultdict(list)
    content = defaultdict(list)
    for line in lines:
        if not line.startswith(('FL_RS_TX ', 'FL_RS_MARK ', 'FL_AMS_REPLY ',
                                'FL_PLAYER_EVENT ', 'FL_EGL_WINDOW ', 'FL_SCENE_DATA ', 'FL_APP_SPAWN_WATCH ')):
            continue
        kind = line.split(' ', 1)[0]
        fields = dict(re.findall(r'(\w+)=([^\s]+)', line))
        try:
            ms = int(fields['ms'])
            if kind == 'FL_RS_MARK':
                if fields['kind'] == 'surface' and fields['app'] == 'guide':
                    surfaces.setdefault(int(fields['owner']), ms)
                continue
            pid = int(fields['pid'])
            if kind == 'FL_APP_SPAWN_WATCH' and fields.get('comm') == 'ohos.sceneboard':
                boards.add(pid)
            elif kind == 'FL_SCENE_DATA' and int(fields['tid']) == pid:
                method = 'query' if int(fields['code']) in (0, 7, 100) else 'update'
                group = (int(fields['key']), method)
                settings[pid][group] = max(settings[pid].get(group, 0), int(fields['n']))
            elif kind == 'FL_RS_TX' and fields['phase'] == 'queue' and fields['scene'] == '1':
                scene[pid][int(fields['n'])] = ms
            elif kind == 'FL_AMS_REPLY' and int(fields['tid']) == pid:
                ams[pid, fields['code']] += 1
            elif kind == 'FL_PLAYER_EVENT' and fields['code'] == '1' and fields['value'] == '5':
                states[pid].append((ms, int(fields['extra'])))
            elif kind == 'FL_EGL_WINDOW' and ' native yuv ' in line:
                imports[pid].append(ms)
            elif kind == 'FL_EGL_WINDOW' and ' content ' in line:
                content[pid].append((ms, int(fields['colors'])))
        except (ValueError, KeyError):
            # Console lines may be truncated or interleaved with kernel output.
            continue

    result = {'scene': {}, 'guide': {}, 'egl': {}}
    for pid, tx in scene.items():
        if boards and pid not in boards:
            continue
        gap = max(((tx[n] - tx[n-1], n-1, n) for n in tx if n-1 in tx), default=None)
        result['scene'][pid] = dict(
            last_sample_n=max(tx), largest_consecutive_gap=gap,
            main_connect=ams[pid, '1034'], main_disconnect=ams[pid, '1003'],
            top_samples=[(key, method, n) for (key, method), n in
                         Counter(settings[pid]).most_common(4)])
    for pid, events in states.items():
        if pid in surfaces:
            result['guide'][pid] = dict(first_surface_ms=surfaces[pid], player_states=events)
    if result['guide']:
        start = min(v['first_surface_ms'] for v in result['guide'].values())
        for pid, samples in content.items():
            samples = [(ms, colors) for ms, colors in samples if ms >= start]
            if samples:
                result['egl'][pid] = dict(
                    first_yuv_layout_ms=next((ms for ms in imports[pid] if ms >= start), None),
                    first_color_sample_ms=next((ms for ms, colors in samples if colors > 0), None),
                    sample_count=len(samples))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('logs', type=Path, nargs='+')
    for log in parser.parse_args().logs:
        with log.open(errors='replace') as stream:
            print(json.dumps({'log': str(log), **analyze(stream)}))
