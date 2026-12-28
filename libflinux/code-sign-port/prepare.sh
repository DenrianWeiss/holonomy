#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
while read -r digest path; do
    case "$path" in
        compat/*|security/selinux/include/classmap.h) continue ;;
        crypto/asymmetric_keys/pkcs7_parser.[ch]|fs/verity/*|fs/code_sign/*|include/linux/*|include/uapi/linux/*)
            mkdir -p "$(dirname "$path")"
            cp "/reference/$path" "$path" ;;
        *) exit 2 ;;
    esac
done </trial/reference.sha256
# Add the official code_sign class at the end of the vendor map.
# Do not renumber existing SELinux classes or alter permission checks.
map=security/selinux/include/classmap.h
sed -n '/{ "code_sign",/,+1p' "/reference/$map" >/tmp/sign-class.inc
grep -q 'remove_cert_chain' /tmp/sign-class.inc
awk '/^[[:space:]]*\{ NULL \}/ { while ((getline line < "/tmp/sign-class.inc") > 0) print line }
     { print }' "$map" > "$map.new"
mv "$map.new" "$map"
test "$(grep -c '"code_sign"' "$map")" = 1
echo 'source "fs/code_sign/Kconfig"' >>fs/Kconfig
echo 'obj-$(CONFIG_SECURITY_CODE_SIGN) += code_sign/' >>fs/Makefile
# Keep the 6.6 parser. Import the authenticated owner attribute handler
# from the pinned OpenHarmony source, including type and duplicate checks.
parser=crypto/asymmetric_keys/pkcs7_parser
sed -n '/^#ifdef CONFIG_SECURITY_CODE_SIGN$/,/^#endif .*CONFIG_SECURITY_CODE_SIGN/p' "/reference/compat/$parser.c" >/tmp/owner.inc
grep -q 'case OID_ownerid:' /tmp/owner.inc
grep -q 'goto repeated;' /tmp/owner.inc
grep -q 'ASN1_UTF8STR' /tmp/owner.inc
grep '^#define sinfo_has_owner_identifier' "/reference/compat/$parser.h" >/tmp/owner-bit.inc
sed -i '/^#define.*sinfo_has_ms_statement_type/r /tmp/owner-bit.inc' "$parser.h"
awk '/case OID_smimeCapabilites:/ { while ((getline line < "/tmp/owner.inc") > 0) print line }
     { print }' "$parser.c" > "$parser.new"
mv "$parser.new" "$parser.c"
test "$(grep -c 'case OID_ownerid:' "$parser.c")" = 1

# Share one parsed PKCS#7 message between certchain policy and signature
# verification, and keep expected lookup misses/successes out of the serial
# hot path. This patch preserves verify_pkcs7_message_sig(), including its
# signature, revocation and trust checks.
patch -p1 < /trial/code-sign-hotpath.patch
# Cache only idle public ECDSA verification transforms in the built-in driver.
patch -p1 < /trial/verify-context.patch

scripts/config --enable SECURITY_CODE_SIGN
make olddefconfig >/result/sign-config.log 2>&1
grep -qx CONFIG_SECURITY_CODE_SIGN=y .config
grep -qx CONFIG_HCK=y .config
grep -qx CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y .config
# The Huawei hook with this name takes struct cs_info *, while the
# OpenHarmony hook takes struct fsverity_info *. Keep the two ABIs separate.
sed -i -E 's/(code_sign_[a-z_]+_lhck)/fl_oh_\1/g' include/linux/code_sign.h \
    include/linux/hck/lite_hck_code_sign.h fs/code_sign/code_sign_misc.c fs/verity/signature.c
cp /trial/hooks.c fs/code_sign/fl_hooks.c
echo 'obj-y += fl_hooks.o' >>fs/code_sign/Makefile
printf '\n' >>fs/code_sign/code_sign_misc.c
cat /trial/ready.c >>fs/code_sign/code_sign_misc.c

# The liblinux ABI uses pointer slots. symtab_init allocates its own header,
# but policydb_read passes empty slots for transition tables (policy v31).
patch -p1 < /trial/selinux-tables.patch
patch -p1 < /trial/selinux-init.patch
