#!/bin/sh
set -eu
archive=${1:-"$PWD/VOL_AL00_7.0.0_115SP10_Code_Opensource.tar.gz"}
echo "4c40ac30ea258c348e34234606b338efb4c7f958ebbb8b8289b2f592ec4b628c  $archive" | shasum -a 256 -c -
mkdir -p out/kbuild
docker run --rm --network none -v "$archive:/source.tar.gz:ro" -v "$PWD/liblinux:/liblinux:ro" -v "$PWD/zircon-pal:/port:ro" -v "$PWD/out/kbuild:/result" -w /build --entrypoint /bin/sh "${KBUILD_IMAGE:-spvm-kbuild:probe}" /port/kbuild.sh
