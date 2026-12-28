/* SPDX-License-Identifier: GPL-2.0-only */
/* Force-included only for the guest-facing uaccess translation unit. */
#include <linux/mm.h>
#include <linux/export.h>
#include <linux/printk.h>
#include <asm/pgtable.h>
#include <asm/uaccess.h>
#include <securec.h>
#include <trace/hooks/liblinux.h>

/* The Zircon runner has no HongMeng pthread TSD layout or direct physical
 * mapping. This boundary always crosses from supervisor to guest memory. */
#undef get_fs
#define get_fs() USER_DS
#define set_fs(limit) ((void)(limit))
#undef page_to_virt
static const unsigned char zircon_zero_page[PAGE_SIZE] __aligned(PAGE_SIZE);
#define page_to_virt(page) zircon_zero_page
/* No tracepoint subscribers in a standalone runner. */
#undef trace_ldk_rvh_copy_to_user
#define trace_ldk_rvh_copy_to_user(...) ((void)0)
#undef strncpy_s
extern int fl_strncpy_s(char *, size_t, const char *, size_t);
#define strncpy_s fl_strncpy_s
