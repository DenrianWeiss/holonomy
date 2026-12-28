#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Separate vtest binary. The active default renderer and epoxy stay untouched.
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(dirname "$here")
work=$root/out/virgl-host-work
export PATH="$root/out/mesa-venv/bin:$PATH"
export PKG_CONFIG_PATH="$work/runtime/lib/pkgconfig"
export CPATH="$root/mesa3d/include"
cd "$work"
[ -f runtime/lib/pkgconfig/epoxy.pc ] || { echo 'Run host-build.sh first' >&2; exit 1; }
[ "$(git -C virglrenderer rev-parse HEAD)" = dd0652b13e589c4c124ea79123a3adcd85173f4f ]
suffix=zlib
if [ "${FL_VTEST_ZLIB:-1}" = 2 ]; then suffix=zlib2; fi
if [ "${FL_VTEST_ZLIB:-1}" = 3 ]; then
    suffix=lz4
    export PKG_CONFIG_PATH="$PKG_CONFIG_PATH:$(brew --prefix lz4)/lib/pkgconfig"
fi
src=virglrenderer-$suffix
if [ ! -d "$src" ]; then
    mkdir "$src"
    git -C virglrenderer archive HEAD | tar -xf - -C "$src"
fi
export GIT_CEILING_DIRECTORIES="$work"
apply_patch_once() {
    if ! git -C "$src" apply --reverse --check "$here/$1" 2>/dev/null; then
        git -C "$src" apply "$here/$1"
    fi
}
apply_patch_once host-metal.patch
if [ "$suffix" = lz4 ] && git -C "$src" apply --reverse --check "$here/host-lz4.patch" 2>/dev/null; then
    :
elif [ "$suffix" = zlib ]; then
    apply_patch_once host-zlib.patch
elif ! git -C "$src" apply --reverse --check "$here/host-zlib2.patch" 2>/dev/null; then
    apply_patch_once host-zlib.patch
    apply_patch_once host-zlib2.patch
fi
if [ "$suffix" = lz4 ]; then apply_patch_once host-lz4.patch; fi
meson setup "build-$suffix" "$src" --prefix="$work/runtime-$suffix" --libdir=lib \
    -Dplatforms=egl -Dvtest=true --wrap-mode=nodownload
ninja -C "build-$suffix" vtest/virgl_test_server
