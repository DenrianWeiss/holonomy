#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run in a disposable LDK tree only.
set -eu
src=samples/ldk/misc.c
dst=samples/ldk/zircon_dac.c
abi=/backend/include/lnxbase/lnxbase.h
{
    echo '// SPDX-License-Identifier: GPL-2.0'
    echo '#include <linux/sched.h>'
    echo '#include <linux/cred.h>'
    echo '#include <liblinux/pal.h>'
    echo '#include <liblinux/internal.h>'
    sed -n '/^struct lnxbase_cred_dac {/,/^unsigned int lnxbase_current_cnode_idx(void);/p' "$abi"
    echo 'static_assert(sizeof(struct lnxbase_cred_dac) == 40);'
    echo 'extern void liblinux_ext_cred_init(struct cred *cred);'
    sed -n '/^void liblinux_get_cred_dac(void)/,/^EXPORT_SYMBOL(liblinux_get_cred_dac);/p' "$src" |
        sed '/cnode_idx = lnxbase_current_cnode_idx();/a\	BUG_ON(!cnode_idx);'
} >"$dst"
grep -q 'cred->fsuid.val = cred_dac.fsuid;' "$dst"
grep -q 'unsigned int lnxbase_current_cnode_idx(void);' "$dst"
echo 'obj-y += zircon_dac.o' >>samples/ldk/Makefile

# LDK frees process nodes through its own RCU hook. The initial shallow
# copy must not alias init_cred.security. Reserve per-node, aligned LSM data
# including room for an offset, even for emergency allocations.
c=arch/liblinux/kernel/cred.c
sed -i '/^	struct cred cred;$/a\	u64 zircon_lsm[32];
/^	cnode_node->cred.non_rcu = 0;$/a\	memset(cnode_node->zircon_lsm, 0, sizeof(cnode_node->zircon_lsm));\
	cnode_node->cred.security = cnode_node->zircon_lsm;
' "$c"
grep -q 'u64 zircon_lsm' "$c"
grep -q 'cred.security = cnode_node->zircon_lsm' "$c"
sed -i '/selinux_cred(cred)->sid = cred_ext.sel_sid;/i\		BUG_ON(!cred->security || cred->security == init_cred.security);\
		BUG_ON((unsigned int)selinux_blob_sizes.lbs_cred > 256 - sizeof(struct task_security_struct));
' arch/liblinux/security/security.c
