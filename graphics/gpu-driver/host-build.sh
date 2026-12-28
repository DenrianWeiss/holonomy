#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Private, pinned macOS vtest build. Never writes to a system prefix.
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(dirname "$here")
work=$root/out/virgl-host-work
export PATH="$root/out/mesa-venv/bin:$PATH"
angle=${ANGLE_LIBDIR:-'/Applications/DevEco-Studio.app/Contents/jbr/Contents/Frameworks/Chromium Embedded Framework.framework/Libraries'}
for tool in git meson ninja pkg-config cc; do
    command -v "$tool" >/dev/null || { echo "$tool missing" >&2; exit 1; }
done
mkdir -p "$work"
cd "$work"
export PKG_CONFIG_PATH="$work/runtime/lib/pkgconfig"
export CPATH="$root/mesa3d/include"
for lib in EGL GLESv2; do
    file="$angle/lib$lib.dylib"
    [ -r "$file" ] || { echo "$file missing" >&2; exit 1; }
    dst="$lib.framework/Versions/Current"
    mkdir -p "$dst"
    if [ ! -L "$dst/$lib" ]; then
        ln -s "$file" "$dst/$lib"
    elif [ "$(readlink "$dst/$lib")" != "$file" ]; then
        echo "Different ANGLE path already configured in $dst" >&2
        exit 1
    fi
done
checkout() {
    if [ ! -d "$1/.git" ]; then
        git init -q "$1"
        git -C "$1" fetch --depth=1 "https://github.com/utmapp/$1.git" "$2"
        git -C "$1" checkout --detach FETCH_HEAD
    fi
    [ "$(git -C "$1" rev-parse HEAD)" = "$2" ] || { echo "$1 revision differs" >&2; exit 1; }
}
checkout libepoxy bf98587477fe68d07b93319ece7b40a7d0e2eabe
checkout virglrenderer dd0652b13e589c4c124ea79123a3adcd85173f4f
if ! git -C virglrenderer apply --reverse --check "$here/host-metal.patch" 2>/dev/null; then
    git -C virglrenderer apply "$here/host-metal.patch"
fi
meson setup build-epoxy libepoxy --prefix="$work/runtime" --libdir=lib \
    -Degl=yes -Dglx=no -Dx11=false -Dtests=false --wrap-mode=nodownload
ninja -C build-epoxy install
meson setup build virglrenderer --prefix="$work/runtime" --libdir=lib \
    -Dplatforms=egl -Dvtest=true --wrap-mode=nodownload
ninja -C build vtest/virgl_test_server
