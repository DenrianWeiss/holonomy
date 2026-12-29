#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
OH=${OH:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}
export PATH="$PWD/out/mesa-venv/bin:$PATH"
prefix="$PWD/out/venus-sdk"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
unset PKG_CONFIG_PATH
cat >out/venus.ini <<INI
[binaries]
c = '$OH/llvm/bin/aarch64-unknown-linux-ohos-clang'
cpp = '$OH/llvm/bin/aarch64-unknown-linux-ohos-clang++'
ar = '$OH/llvm/bin/llvm-ar'
strip = '$OH/llvm/bin/llvm-strip'
pkg-config = '$(command -v pkg-config)'
[host_machine]
system = 'linux'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'
[properties]
needs_exe_wrapper = true
fl_ohos_icd = true
INI
common=(--cross-file out/venus.ini --prefix "$prefix" --libdir lib --buildtype release --wrap-mode=nofallback)
meson setup out/drm-oh libdrm "${common[@]}" -Dauto_features=disabled -Ddefault_library=static -Dtests=false
ninja -C out/drm-oh install
meson setup out/venus mesa3d "${common[@]}" -Dvulkan-drivers=virtio -Dgallium-drivers= -Dplatforms= -Degl=disabled -Dgles1=disabled -Dgles2=disabled -Dglx=disabled -Dgbm=disabled -Dopengl=false -Dllvm=disabled -Dzstd=disabled -Dxmlconfig=disabled -Dc_args=-DFL_STANDALONE_ICD -Dcpp_args=-DFL_STANDALONE_ICD
ninja -j6 -C out/venus src/virtio/vulkan/libvulkan_virtio.so
