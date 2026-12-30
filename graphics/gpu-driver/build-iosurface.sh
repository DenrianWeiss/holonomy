#!/bin/sh
# Separate experimental server. Never edit the running v6 source or binary.
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(dirname "$here")
work=$root/out/virgl-host-work
export PATH="$root/out/mesa-venv/bin:$PATH"
export PKG_CONFIG_PATH="$work/runtime/lib/pkgconfig:$(brew --prefix lz4)/lib/pkgconfig"
export CPATH="$root/mesa3d/include"
cd "$work"
[ "$(git -C virglrenderer rev-parse HEAD)" = dd0652b13e589c4c124ea79123a3adcd85173f4f ]
src=virglrenderer-iosurface
mkdir -p "$src"
git -C virglrenderer archive HEAD | tar -xf - -C "$src"
export GIT_CEILING_DIRECTORIES="$work"
for part in metal zlib zlib2 lz4 delta duplex sparse readback targets compare iosurface blocks bands; do
    git -C "$src" apply "$here/host-$part.patch"
done
cp "$here/host-bands.h" "$root/egl-driver/oh_vtest_blocks.h" "$here/host-compare.h" "$here/host-iosurface.m" "$here/iosurface-display.h" "$src/vtest/"
meson setup build-iosurface "$src" -Dplatforms=egl -Dvtest=true --wrap-mode=nodownload
ninja -j2 -C build-iosurface vtest/virgl_test_server
