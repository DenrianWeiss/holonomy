#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")/.."
out=out/codec
mkdir -p "$out"
inc=out/extra-dev-src/third_party_openmax-master/api/1.1.2
if [ ! -f "$inc/codec_omx_ext.h" ]; then
    mkdir -p out/extra-dev-src
    if [ ! -f "$out/openmax.tgz" ]; then
        curl -fsSL https://codeload.github.com/openharmony/third_party_openmax/tar.gz/refs/heads/master -o "$out/openmax.tgz"
    fi
    echo "f3530dc4492d85e1f62547e97ce1a96145d33a3458cdcebed7892d87485e14ed  $out/openmax.tgz" | shasum -a 256 -c -
    tar -xzf "$out/openmax.tgz" -C out/extra-dev-src third_party_openmax-master/api/1.1.2
fi
target=${1:-arm}
if [ "$target" = host ]; then
    cc=${CXX:-c++}
    dst=$out/libomx_audio_codec.z.so
    lib=$out/libfl_encoder_host.a
    set --
elif [ "$target" = arm ]; then
    cc=${OHOS_NATIVE:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}/llvm/bin/aarch64-unknown-linux-ohos-clang++
    dst=$out/ohos/libomx_audio_codec.z.so
    mkdir -p "$out/ohos"
    lib=$out/libfl_encoder.a
    set -- -static-libstdc++ -Wl,-z,defs,--exclude-libs,ALL,-soname,libomx_audio_codec.z.so
else
    exit 2
fi
if [ ! -f "$lib" ] || [ codec/encoder.c -nt "$lib" ] || [ codec/encoder.h -nt "$lib" ]; then
    sh codec/build.sh "$target"
fi
"$cc" -O2 -Wall -Wextra -Werror -std=c++17 -I"$inc" -fPIC -shared omx/component.cpp "$lib" -lm "$@" -o "$dst.tmp"
mv "$dst.tmp" "$dst"
