#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
base=out/egl
jobs=6
probe_flags=()
drivers=softpipe
flags=-DFL_STANDALONE_ICD
variant=softpipe
if [[ ${1:-} == --virgl || ${1:-} == --virgl-rs || ${1:-} == --virgl-rs-zlib || ${1:-} == --virgl-rs-zlib2 || ${1:-} == --virgl-rs-lz4 || ${1:-} == --virgl-rs-delta || ${1:-} == --virgl-rs-duplex || ${1:-} == --virgl-rs-sparse ]]; then
    variant=${1#--}
    base=out/egl-virgl
    jobs=3
    if [[ $variant == virgl ]]; then probe_flags=(-DFL_VIRGL_PROBE); fi
    drivers=softpipe,virgl
    flags="-DFL_STANDALONE_ICD -DFL_EGL_BOOT_TRACE=1"
elif (( $# )); then
    echo "Usage: $0 [--virgl|--virgl-rs|--virgl-rs-zlib|--virgl-rs-zlib2|--virgl-rs-lz4|--virgl-rs-delta|--virgl-rs-duplex|--virgl-rs-sparse]" >&2
    exit 2
fi
case ${FL_VIRGL_ONLY:-0} in
    0) ;;
    1)
        [[ $variant == virgl* ]] || { echo "FL_VIRGL_ONLY requires a virgl variant" >&2; exit 2; }
        drivers=virgl
        ;;
    *) echo "FL_VIRGL_ONLY must be 0 or 1" >&2; exit 2;;
esac
OH=${OH:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}
export PATH="$PWD/out/mesa-venv/bin:$PATH"
prefix="$PWD/${base}-sdk"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
unset PKG_CONFIG_PATH
mkdir -p out
cat >${base}-cross.ini <<INI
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
common=(--cross-file ${base}-cross.ini --prefix "$prefix" --libdir lib --buildtype release --wrap-mode=nofallback)
if [ ! -s "$prefix/lib/libdrm.a" ]; then
  meson setup ${base}-drm libdrm "${common[@]}" -Dauto_features=disabled -Ddefault_library=static -Dtests=false
  ninja -j"$jobs" -C ${base}-drm install
fi
if [ ! -f ${base}-src/.complete ]; then
    mkdir -p ${base}-src
    rsync -a --exclude=.git/ mesa3d/ ${base}-src/
    cat mesa3d/VERSION >${base}-src/.complete
fi
python3 -B egl-driver/prepare.py "${base}-src" "$variant"
extra=()
if [ -e ${base}-mesa/build.ninja ]; then extra=(--reconfigure); fi
meson setup ${base}-mesa ${base}-src ${extra[@]+"${extra[@]}"} "${common[@]}" -Degl-lib-suffix=_impl -Dunversion-libgallium=true -Dvulkan-drivers= -Dgallium-drivers="$drivers" -Dplatforms= -Degl=enabled -Dgles1=enabled -Dgles2=enabled -Dglx=disabled -Dgbm=disabled -Dopengl=true -Dllvm=disabled -Dzstd=disabled -Dxmlconfig=disabled -Dc_args="$flags" -Dcpp_args="$flags"
ninja -j"$jobs" -C ${base}-mesa install

driver="$PWD/${base}-driver"
if [[ $variant == virgl-rs* ]]; then driver="$PWD/out/egl-${variant}-driver"; fi
mkdir -p "$driver"
for lib in EGL_impl GLESv1_impl GLESv2_impl gallium_dri; do
    "$OH/llvm/bin/llvm-strip" --strip-debug -o "$driver/lib$lib.so" "$prefix/lib/lib$lib.so"
done
ln -sfn libGLESv2_impl.so "$driver/libGLESv3_impl.so"
"$OH/llvm/bin/aarch64-unknown-linux-ohos-clang" -Wall -Werror ${probe_flags[@]+"${probe_flags[@]}"} -I${base}-src/include egl-driver/probe.c -L"$driver" -lEGL_impl -lGLESv2_impl -o "$driver/probe"
python3 -B egl-driver/check.py "$OH/llvm/bin" "$driver"
