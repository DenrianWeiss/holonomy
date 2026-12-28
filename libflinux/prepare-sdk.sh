#!/bin/sh
set -eu
mkdir -p out
cd out
bundle=https://storage.googleapis.com/fuchsia-public-artifacts-release/builds/8702725830862948657/product_bundles/terminal.qemu-arm64/system_a
fetch() {
    if [ ! -f "$1" ]; then
        curl --fail --location --retry 2 -o "$1.part" "$2"
        echo "$3  $1.part" | shasum -a 256 -c -
        mv "$1.part" "$1"
    else
        echo "$3  $1" | shasum -a 256 -c -
    fi
}
fetch sdk.zip "${SDK_URL:-https://chrome-infra-packages.appspot.com/dl/fuchsia/sdk/core/mac-amd64/+/version:29.20250925.6.1}" 1de386dadcac8de161cb3f531733341f5455c5a4687a2730a02b7781021bcb7c
fetch fuchsia.zbi "$bundle/fuchsia.zbi" 19207e1f087b156517b362984cd24b379ebd8bebe0ad9f30d866471bd7d5fdc2
fetch shim.bin "$bundle/linux-arm64-boot-shim.bin" 1fd8b8ef8b2f26d1ccb2b436ef12bc2fdfffe966ccd2723e2979b48ded2dccb0
unzip -oq sdk.zip 'arch/arm64/sysroot/include/*' 'arch/arm64/sysroot/lib/*' tools/x64/zbi -d sdk
chmod +x sdk/tools/x64/zbi
