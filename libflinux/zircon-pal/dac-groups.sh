#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Only the non-MULTIUSER branch. Use DevHost's PAL signatures and keep
# explicit group_info searches independent from the current task.
set -eu
h=include/linux/cred.h
grep -qx '# CONFIG_MULTIUSER is not set' .config
sed -n '/^int groups_search(/,/^}/p' kernel/groups.c | sed '1s/^int /static inline int /' > /tmp/group-search.h
grep -q 'gid_gt(' /tmp/group-search.h
sed -i '/^static inline int in_group_p(/,/^}/c\extern int liblinux_pal_in_group_p(unsigned int gid);\
static inline int in_group_p(kgid_t grp)\
{\
	return liblinux_pal_in_group_p(grp.val);\
}
    /^static inline int in_egroup_p(/,/^}/c\extern int liblinux_pal_in_egroup_p(unsigned int gid);\
static inline int in_egroup_p(kgid_t grp)\
{\
	return liblinux_pal_in_egroup_p(grp.val);\
}
    /^static inline int groups_search(/r /tmp/group-search.h
    /^static inline int groups_search(/,/^}/d
' "$h"
grep -q 'liblinux_pal_in_egroup_p(grp.val)' "$h"
grep -q 'gid_gt(' "$h"
