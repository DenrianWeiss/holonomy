#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run from libflinux after make el5-sign-build out/el5-sign-core/guest.so.
# Read the two builds and the PAL provider. No image or kernel is modified.
set -eu
core=out/el5-sign-core
baseline=out/policy-sign-core
llvm=${LLVM:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native/llvm/bin}
test ! -L "$core"
test -s "$core/vmlinux"
python3 -B zircon-pal/check-virt.py "$core"
python3 -B zircon-pal/test-layout.py "$core/vmlinux"
python3 -B zircon-pal/test-layout.py "$core/guest.so"
symbols=$(mktemp)
trap 'rm -f "$symbols"' EXIT
"$llvm/llvm-nm" --dynamic --defined-only "$core/guest.so" >"$symbols"
for sym in fscrypt_ioctl_set_policy fscrypt_ioctl_get_policy fscrypt_ioctl_get_policy_ex \
    fscrypt_ioctl_get_nonce fscrypt_ioctl_add_key fscrypt_ioctl_remove_key \
    fscrypt_ioctl_remove_key_all_users fscrypt_ioctl_get_key_status \
    fscrypt_enqueue_decrypt_work fscrypt_decrypt_pagecache_blocks \
    fscrypt_destroy_keyring fscrypt_drop_inode ext4_ioctl \
    fsverity_ioctl_enable fsverity_ioctl_measure fsverity_ioctl_enable_code_sign \
    fsverity_verify_blocks fl_eth_register fl_eth_unregister fl_eth_tx fl_eth_rx \
    fl_eth_link fl_eth_up; do
    grep -q " T $sym\$" "$symbols" || { echo "Missing export $sym" >&2; exit 1; }
done
python3 -B - "$baseline" "$core" "$llvm" <<'PY'
from pathlib import Path
import subprocess
import sys

baseline, core, llvm = map(Path, sys.argv[1:])
def entries(directory, filename):
    return set((directory / filename).read_text().splitlines())

def dynamic_imports(directory):
    output = subprocess.check_output([llvm / 'llvm-nm', '--dynamic', '--undefined-only',
                                      directory / 'guest.so'], text=True)
    return {line.split()[-1] for line in output.splitlines() if line.strip()}

original = entries(baseline, 'config')
updated = entries(core, 'config')
removed = sorted(x for x in original - updated if x.endswith('=y'))
if removed:
    sys.exit(f'Lost policy kernel features: {removed}')
added = entries(core, 'vmlinux.imports') - entries(baseline, 'vmlinux.imports')
added.update(dynamic_imports(core) - dynamic_imports(baseline))
# The older policy build predates virtual timers. Require both entry points
# in the guest and in the actual provider before accepting this ABI delta.
timers = {'lnxbase_vtimer_init', 'lnxbase_vtimer_set_next_event'}
provider = core.parent / 'libdh-lnxbase.so.1'
exports = subprocess.check_output([llvm / 'llvm-nm', '--dynamic', '--defined-only',
                                   provider], text=True)
provided = {row.split()[-1] for row in exports.splitlines() if ' T ' in row}
missing = timers - (provided & dynamic_imports(core))
if missing:
    sys.exit(f'Missing guest/PAL virtual timer bindings: {sorted(missing)}')
added -= timers
if added:
    sys.exit(f'New kernel imports need review: {sorted(added)}')
print('PASS ext4 fscrypt, keyring, verity and signing exports; Ethernet exports and virtual timer bindings verified, no unreviewed PAL imports')
PY
