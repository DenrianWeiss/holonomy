#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# GNU ld evaluates RW_DATA's AT(ADDR(.data) - LOAD_OFFSET) using the
# first output section with this name. Leave that name to RW_DATA alone.
set -eu
script=arch/liblinux/kernel/liblinux.lds.S
sed '
/^[[:space:]]*\.data : { \*(\.data\.read_mostly)/s/\.data :/.fl_read_mostly :/
/^[[:space:]]*\.data : { \*(\.data\.rel)/s/\.data :/.fl_rel :/
/^[[:space:]]*\.data : {$/s/\.data :/.fl_unimpl :/
' "$script" > "$script.new"
mv "$script.new" "$script"
for name in fl_read_mostly fl_rel fl_unimpl; do
    test "$(grep -c "^[[:space:]]*\\.$name :" "$script")" = 1
done
# The Fuchsia ARM64 images and board contract use 4 KiB pages. Without this,
# GNU ld rounds PT_GNU_RELRO up to a 64 KiB boundary outside the mapping.
echo 'LDFLAGS_vmlinux += -z max-page-size=4096 -z common-page-size=4096' >>arch/liblinux/Makefile
