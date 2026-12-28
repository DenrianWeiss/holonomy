#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Outputs stay under out/codec. Use "arm" to omit native-only tests.
set -eu
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=${FL_CODEC_OUT:-"$src/../out/codec"}
native=${OHOS_NATIVE:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}
bin=$native/llvm/bin
jobs=${JOBS:-4}
mkdir -p "$out"
cd "$out"

source_tree() {
    name=$1
    archive=$2
    url=$3
    hash=$4
    if [ ! -f "$archive" ]; then
        curl -fLsS --retry 2 --max-time 120 "$url" -o "$archive.tmp"
        mv "$archive.tmp" "$archive"
    fi
    printf '%s  %s\n' "$hash" "$archive" | shasum -a 256 -c -
    if [ ! -f "$name/.source-$hash" ]; then
        mkdir -p "$name"
        tar -xzf "$archive" --strip-components=1 -C "$name"
        touch "$name/.source-$hash"
    fi
}

source_tree x264 x264-31e19f92.tar.gz \
    https://codeload.github.com/mirror/x264/tar.gz/31e19f92f00c7003fa115047ce50978bc98c3a0d \
    d053c9d86988d6bc78237ca5205865c5ddf99c98ef4cd9927eec8f6d388f6dd9
source_tree kvazaar kvazaar.tar.gz \
    https://codeload.github.com/ultravideo/kvazaar/tar.gz/refs/tags/v2.3.1 \
    c5a1699d0bd50bc6bdba485b3438a5681a43d7b2c4fd6311a144740bfa59c9cc

build() {
    target=$1
    mkdir -p "x-$target"
    if [ "$target" = arm ]; then
        compiler=$bin/aarch64-unknown-linux-ohos-clang
        lib=libfl_encoder.a
        # Kvazaar's CMake appends an x86 assembler flag on unrecognized OSes.
        # Use its POSIX settings, retaining the OHOS compiler and sysroot.
        set -- "-DCMAKE_TOOLCHAIN_FILE=$native/build/cmake/ohos.toolchain.cmake" \
            -DOHOS_ARCH=arm64-v8a -DLINUX=ON
    else
        compiler=${CC:-cc}
        lib=libfl_encoder_host.a
        set --
    fi
    (
        cd "x-$target"
        set --
        if [ "$target" = arm ]; then
            export AR="$bin/llvm-ar" RANLIB="$bin/llvm-ranlib" STRIP="$bin/llvm-strip"
            set -- --host=aarch64-linux
        fi
        if [ ! -f config.mak ] || [ ../x264/configure -nt config.mak ]; then
            CC="$compiler" ../x264/configure "$@" --enable-static --enable-pic \
                --disable-cli --disable-opencl --disable-asm --bit-depth=8 --chroma-format=420
        fi
        make -j"$jobs" libx264.a
    )
    cmake -S kvazaar -B "k-$target" -G Ninja "$@" -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=Release
    cmake --build "k-$target" --target kvazaar --parallel "$jobs"
    "$compiler" -std=c11 -O2 -fPIC -Wall -Wextra -Werror -I"x-$target" -Ix264 -Ikvazaar/src \
        -c "$src/encoder.c" -o "$target.o"
    if [ "$target" = host ] && [ "$(uname)" = Darwin ]; then
        /usr/bin/libtool -static -o "$lib.tmp" host.o x-host/libx264.a k-host/libkvazaar.a
    else
        printf 'create %s.tmp\naddmod %s.o\naddlib x-%s/libx264.a\naddlib k-%s/libkvazaar.a\nsave\nend\n' \
            "$lib" "$target" "$target" "$target" | "$bin/llvm-ar" -M
    fi
    mv "$lib.tmp" "$lib"
    set --
    if [ "$target" = arm ]; then set -- -static; fi
    "$compiler" -std=c11 -O2 -Wall -Wextra -Werror "$@" "$src/test_encoder.c" "$lib" -lm -o "test_$target"
}

case ${1:-both} in
    both) build arm; build host ;;
    arm|host) build "$1" ;;
    *) echo "usage: $0 [arm|host|both]" >&2; exit 2 ;;
esac
