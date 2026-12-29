#!/bin/bash
# Standalone Android HAL builds. Never install Mesa's link-only Android stubs.
set -eu
cd "$(dirname "$0")/.."
export PATH="$PWD/out/mesa-venv/bin:$PATH"
ndk=${NDK:-"$PWD/out/android-ndk-r27d"}
tools="$ndk/toolchains/llvm/prebuilt/darwin-x86_64/bin"
case "${1:-}" in
  arm64) triple=aarch64-linux-android; cpu=aarch64; family=aarch64;;
  arm) triple=armv7a-linux-androideabi; cpu=armv7a; family=arm;;
  *) echo 'pass arm64 or arm' >&2; exit 2;;
esac
dir="$PWD/out/anco-$1"
prefix="$dir/sdk"
mkdir -p "$dir"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
unset PKG_CONFIG_PATH
cat >"$dir/android.ini" <<INI
[binaries]
c = '$tools/${triple}30-clang'
cpp = '$tools/${triple}30-clang++'
ar = '$tools/llvm-ar'
strip = '$tools/llvm-strip'
pkg-config = '$(command -v pkg-config)'
[host_machine]
system = 'android'
cpu_family = '$family'
cpu = '$cpu'
endian = 'little'
[properties]
needs_exe_wrapper = true
fl_anco_exports = '$PWD/anco-driver/anco.sym'
[built-in options]
cpp_link_args = ['-static-libstdc++']
INI
common=(--cross-file "$dir/android.ini" --prefix "$prefix" --libdir lib --buildtype release --wrap-mode=nofallback)
meson setup "$dir/drm" libdrm "${common[@]}" -Dauto_features=disabled -Ddefault_library=static -Dtests=false
ninja -j4 -C "$dir/drm" install
meson setup "$dir/mesa" mesa3d "${common[@]}" -Dvulkan-drivers=virtio -Dgallium-drivers= -Dplatforms=android -Dandroid-stub=true -Dandroid-libbacktrace=disabled -Dplatform-sdk-version=30 -Degl=disabled -Dgles1=disabled -Dgles2=disabled -Dglx=disabled -Dgbm=disabled -Dopengl=false -Dllvm=disabled -Dzstd=disabled -Dxmlconfig=disabled
ninja -j4 -C "$dir/mesa" src/virtio/vulkan/libvulkan_virtio.so "src/virtio/vulkan/virtio_icd.$cpu.json"
meson install -C "$dir/mesa" --no-rebuild --tags runtime --skip-subprojects
