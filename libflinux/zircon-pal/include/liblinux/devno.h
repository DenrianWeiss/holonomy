// SPDX-License-Identifier: GPL-2.0-only
#pragma once
int liblinux_pal_register_chrdev_region(unsigned, unsigned, int, const char *, unsigned *);
void liblinux_pal_unregister_chrdev_region(unsigned, unsigned, int);
int liblinux_pal_register_blkdev_region(unsigned, const char *, unsigned *);
void liblinux_pal_unregister_blkdev_region(unsigned, const char *);
