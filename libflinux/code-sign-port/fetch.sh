#!/bin/sh
# Download only public reference files. A moving branch must still match
# the pinned hashes before anything is used by the isolated build.
set -eu
mkdir -p out/oh-verity
while read -r digest path; do
    target="out/oh-verity/$path"
    mkdir -p "$(dirname "$target")"
    if test -f "$target" && echo "$digest  $target" | shasum -a 256 -c - >/dev/null; then
        continue
    fi
    source_path="$path"
    case "$path" in
        compat/*) repo=kernel_linux_5.10; source_path=${path#compat/} ;;
        fs/code_sign/*) repo=kernel_linux_common_modules; source_path=${path#fs/} ;;
        include/linux/xpm_types.h) repo=kernel_linux_5.10 ;;
        *) repo=kernel_linux_6.6 ;;
    esac
    curl -fLsS --max-time 30 "https://raw.gitcode.com/openharmony/$repo/raw/master/$source_path" -o "$target.part"
    echo "$digest  $target.part" | shasum -a 256 -c -
    mv "$target.part" "$target"
done <code-sign-port/reference.sha256
