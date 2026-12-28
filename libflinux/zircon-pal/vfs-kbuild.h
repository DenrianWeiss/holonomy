/* SPDX-License-Identifier: GPL-2.0-only */
/* The guest exits restricted mode before each syscall. Serialize entry to
 * the PAL descriptor table instead of accessing a HongMeng task via TSD. */
#include <linux/cdev.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/splice.h>
#include <linux/compat.h>
#include <linux/backing-dev.h>
#include <linux/kmemleak.h>
#include <linux/syscalls.h>
#include <liblinux/kapi.h>
#include <liblinux/sched.h>
extern void lock_guest(void);
extern void unlock_guest(void);
static inline void zircon_vfs_return(void *unused)
{
    (void)unused;
    unlock_guest();
}
#undef liblinux_ctx_guard
#define liblinux_ctx_guard(type, ret) \
    type ret __attribute__((cleanup(zircon_vfs_return))) = 0; \
    lock_guest()
