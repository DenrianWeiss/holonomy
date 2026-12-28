#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Compile the reference object set in an isolated vendor kernel. Do not
# install or link this diagnostic build into any bootable image.
set -eu
export LC_ALL=C ARCH=arm64 USE_HM_KERNEL=true
tar xzf /source.tar.gz ./kernel/kernel/linux-6.6-lts
cd kernel/kernel/linux-6.6-lts
cp /base-config .config
sh /port/context-kbuild.sh
sh /port/net-config.sh
sh /trial/prepare.sh
parser=crypto/asymmetric_keys/pkcs7_parser
export KCFLAGS="-ffixed-x18 -I$PWD/arch/liblinux/security -I$PWD/arch/liblinux/net -I$PWD/arch/liblinux/kernel/sched"
make -k -j6 fs/verity/ fs/code_sign/ crypto/asymmetric_keys/ lib/oid_registry.o >/result/compile.log 2>&1 || {
    grep -E 'error:|No rule to make' /result/compile.log | sort -u | head -20
    exit 1
}
nm fs/verity/enable.o | grep ' T fsverity_ioctl_enable_code_sign$'
ld -r -o /result/combined.o fs/verity/*.o fs/code_sign/*.o "$parser.o" lib/oid_registry.o
nm -u /result/combined.o > /result/undefined
nm --defined-only /result/combined.o > /result/defined
for name in verify_certchain check_descriptor before_measurement after_measurement; do
    grep -E " [Dd] __lvh_fl_oh_code_sign_${name}_lhck$" /result/defined
    grep -E " [Tt] code_sign_${name}$" /result/defined
done
