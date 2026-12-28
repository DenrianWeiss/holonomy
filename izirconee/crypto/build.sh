#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
cd "$(dirname "$0")/.."
revision=f42be90d665b6a376177648ccbb76fbbd6497c13
digest=716d4f56be39eefdd2514a96b76270304e25863de8270d9f621577c7b2d83a15
out="$PWD/out/crypto"
src="$out/boringssl-$revision"
sdk="${SDK:-$PWD/../libflinux/out/sdk}"
llvm="${LLVM:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native/llvm/bin}"
mkdir -p "$out"
archive="$out/boring.tar.gz"
if [[ ! -f $archive ]]; then
    curl --fail --silent --show-error --location --retry 2 \
        "https://codeload.github.com/google/boringssl/tar.gz/$revision" -o "$archive.tmp"
    mv "$archive.tmp" "$archive"
fi
printf '%s  %s\n' "$digest" "$archive" | shasum -a 256 -c -
if [[ ! -f "$src/.extracted" ]]; then
    tar -xzf "$archive" -C "$out"
    touch "$src/.extracted"
fi
export GOCACHE="$out/go-cache" GOPATH="$out/go" GOPROXY=off
if [[ ${1:-} == --host ]]; then
    build="$out/mac"
    cmake -G Ninja -S "$src" -B "$build" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
        -DCMAKE_BUILD_TYPE=Release
    cmake --build "$build" --target crypto -j "${JOBS:-5}"
    mkdir -p "$build/lib"
    cp "$build/crypto/libcrypto.a" "$build/lib/libcrypto.a"
    ln -sfn "$src/include" "$build/include"
    exit 0
fi
build="$out/fuchsia"
target=aarch64-unknown-fuchsia
flags="-U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 -mno-outline-atomics -ffunction-sections -fdata-sections -fPIC"
cmake -G Ninja -S "$src" -B "$build" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DCMAKE_SYSTEM_NAME=Generic -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
    -DCMAKE_C_COMPILER="$llvm/clang" -DCMAKE_CXX_COMPILER="$llvm/clang++" \
    -DCMAKE_C_COMPILER_TARGET="$target" -DCMAKE_CXX_COMPILER_TARGET="$target" \
    -DCMAKE_ASM_COMPILER="$llvm/clang" -DCMAKE_ASM_COMPILER_TARGET="$target" \
    -DCMAKE_SYSROOT="$sdk/arch/arm64/sysroot" \
    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
    -DCMAKE_AR="$llvm/llvm-ar" -DCMAKE_RANLIB="$llvm/llvm-ranlib" \
    -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags" -DCMAKE_ASM_FLAGS="$flags" \
    -DCMAKE_BUILD_TYPE=Release
cmake --build "$build" --target crypto -j "${JOBS:-5}"
cp "$build/crypto/libcrypto.a" "$out/libcrypto.a"
ln -sfn "$src/include" "$out/include"
# The SDK sysroot does not include compiler-rt. Use only the freestanding
# AArch64 integer helpers required by BN_div, without any OHOS OS libraries.
builtins="${BUILTINS:-$("$llvm/clang" -print-resource-dir)/lib/aarch64-linux-ohos/libclang_rt.builtins.a}"
(
    cd "$out"
    "$llvm/llvm-ar" x "$builtins" udivti3.c.o udivmodti4.c.o
    "$llvm/llvm-ar" rcs libcrypto.a udivti3.c.o udivmodti4.c.o
)
