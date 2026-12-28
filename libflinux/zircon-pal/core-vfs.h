/* SPDX-License-Identifier: GPL-2.0-only */
/* portable.awk excludes hwbootfail. Its ksys_statfs override in
 * arch/liblinux/fs/misc.c has no target in the portable kernel.
 * Restrict this config adjustment to that translation unit. */
#undef CONFIG_BOOT_DETECTOR
