#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
OH=${OH:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}
HMS=${HMS:-"$OH/../../hms/native"}
mkdir -p out/xengine
cc=("$OH/llvm/bin/aarch64-unknown-linux-ohos-clang++" -std=c++17 -fno-exceptions -fno-rtti -I"$HMS/sysroot/usr/include" -Wall -Werror -O2 -fPIC -fno-stack-protector -ffreestanding)
"${cc[@]}" -shared -nostdlib -Wl,-soname,libxengine.so,-z,defs,-z,now xengine-compat/xeg.cpp -o out/xengine/libxengine.so
