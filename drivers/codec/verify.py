"""Decode the actual Annex B output and check keyframes and reconstructed pixels."""
import argparse
import json
from pathlib import Path
import subprocess

WIDTH, HEIGHT = 178, 146


def check(path, codec):
    info = json.loads(subprocess.check_output([
        "ffprobe", "-v", "error", "-show_frames", "-show_entries",
        "stream=width,height,codec_name:frame=key_frame", "-of", "json", str(path)]))
    stream, = info["streams"]
    if (stream["width"], stream["height"], stream["codec_name"]) != (WIDTH, HEIGHT, codec):
        raise ValueError(stream)
    keys = [i for i, frame in enumerate(info["frames"]) if frame["key_frame"]]
    if keys != [0, 4, 14]:
        raise ValueError(f"invalid keyframe schedule {keys}")
    raw = subprocess.check_output([
        "ffmpeg", "-v", "error", "-xerror", "-i", str(path),
        "-pix_fmt", "yuv420p", "-f", "rawvideo", "-"])
    pixels = WIDTH * HEIGHT
    step = pixels * 3 // 2
    if len(raw) != step * 16:
        raise ValueError("expected 16 decoded I420 pictures")
    errors = []
    for i in range(16):
        picture = raw[i*step:(i+1)*step]
        expected = bytes(32 + (x + y + i*4) % 160 for y in range(HEIGHT) for x in range(WIDTH))
        expected += bytes([64+i]) * (pixels//4) + bytes([180-i]) * (pixels//4)
        errors.append(sum(abs(a - b) for a, b in zip(picture, expected)) / step)
    if max(errors) > 6:
        raise ValueError(f"decoded pixels outside tolerance: {errors}")
    print(f"{path} {codec} 16 pictures {WIDTH}x{HEIGHT} keyframes {keys} max MAE {max(errors):.3f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("avc", type=Path)
    parser.add_argument("hevc", type=Path)
    args = parser.parse_args()
    check(args.avc, "h264")
    check(args.hevc, "hevc")
