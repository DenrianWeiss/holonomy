#!/bin/sh
# Run from libflinux. Leave the existing core intact for comparisons.
set -eu
archive=${1:-"$PWD/VOL_AL00_7.0.0_115SP10_Code_Opensource.tar.gz"}
echo "4c40ac30ea258c348e34234606b338efb4c7f958ebbb8b8289b2f592ec4b628c  $archive" | shasum -a 256 -c -
(cd out/oh-verity && shasum -a 256 -c ../../code-sign-port/reference.sha256)
set --
dest=out/sign-core
script=portable-build.sh
fscrypt=0
case "${FL_SIGN_BUILD:-core}" in
    core) ;;
    candidate) dest=out/next-sign-core ;;
    policy) dest=out/policy-sign-core ;;
    el5) dest=out/el5-sign-core; fscrypt=1 ;;
    devhost)
        dest=out/sign-devhost
        script=portable-devhost.sh
        test -s out/sign-core/kernel-objects.tar.gz
        set -- -v "$PWD/out/sign-core:/core:ro" -v "$PWD/devhost-api:/api:ro" ;;
    *) exit 2 ;;
esac
mkdir -p "$dest"
test ! -L "$dest"
docker run --rm --network none -e FL_VARIANT=verity -e FL_CODE_SIGN=1 -e FL_FSCRYPT="$fscrypt" -w /build \
    -v "$archive:/source.tar.gz:ro" -v "$PWD/out/oh-verity:/reference:ro" \
    -v "$PWD/liblinux:/liblinux:ro" -v "$PWD/devhost:/backend:ro" -v "$PWD/zircon-pal:/port:ro" \
    -v "$PWD/$dest:/result" -v "$PWD/code-sign-port:/trial:ro" \
    "$@" --entrypoint /bin/sh "${KBUILD_IMAGE:-spvm-kbuild:probe}" "/port/$script"
