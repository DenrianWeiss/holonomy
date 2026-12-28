// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// devhost/include/lnxbase/lnxbase.h. Supervisor-owned, never copied from guest memory.
struct lnxbase_cred_dac {
    unsigned cnode_idx, uid, gid, suid, sgid, euid, egid, fsuid, fsgid;
    int umask;
};
_Static_assert(sizeof(struct lnxbase_cred_dac) == 40, "ARM64 DAC snapshot");
int fl_dac_enter(const struct lnxbase_cred_dac *, const unsigned *, unsigned);
int liblinux_pal_in_group_p(unsigned);
int liblinux_pal_in_egroup_p(unsigned);
void fl_dac_leave(void);
void lnxbase_get_dac(struct lnxbase_cred_dac *);
unsigned lnxbase_current_cnode_idx(void);
