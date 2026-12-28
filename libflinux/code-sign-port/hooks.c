// SPDX-License-Identifier: GPL-2.0-only
// Instantiate the four OpenHarmony hook slots once, in the isolated build.
struct fsverity_info;
struct inode;
#define CREATE_LITE_VENDOR_HOOK
#include <linux/hck/lite_hck_code_sign.h>
