/* SPDX-License-Identifier: GPL-2.0-only */
#include "vfs-kbuild.h"
/* The static runner selects functions by symbol. Only the full vmlinux
 * build uses the .text.override section for override target discovery. */
#undef __override
#define __override
