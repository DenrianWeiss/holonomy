#!/bin/sh
# Retain Huawei's liblinux ioctl dispatch. Pull in only the matching 6.6
# filesystem helpers so the generic compat_ptr_ioctl does not replace it.
set -eu
for key in EXT4_FS FS_VERITY JBD2 FS_MBCACHE QUOTA FS_IOMAP; do
    grep -qx "CONFIG_$key=y" .config
done
{
    sed -n '1,/^#define FIEMAP_MAX_EXTENTS/p
            /^int fiemap_fill_next_extent(/,/^EXPORT_SYMBOL(fiemap_fill_next_extent);/p
            /^int fiemap_prep(/,/^EXPORT_SYMBOL(fiemap_prep);/p
            /^void fileattr_fill_flags(/,/^EXPORT_SYMBOL(fileattr_fill_flags);/p' fs/ioctl.c
    echo '#include <linux/highuid.h>'
    sed -n '/^int fs_overflowuid = /,/^EXPORT_SYMBOL(fs_overflowgid);/p' kernel/sys.c
    sed -n '/^int __cond_resched_lock(spinlock_t \*lock)$/,/^EXPORT_SYMBOL(__cond_resched_lock);/p' kernel/sched/core.c
    # The Zircon PAL has no folio migration. Match the existing liblinux
    # buffer_migrate_folio error for the 6.6 no-reference variant.
    cat <<'C'
#include <linux/migrate.h>
int buffer_migrate_folio_norefs(struct address_space *mapping,
        struct folio *dst, struct folio *src, enum migrate_mode mode)
{
    return -ENOSYS;
}
C
} >fs/zircon_ext4.c
for sym in fiemap_fill_next_extent fiemap_prep fileattr_fill_flags fs_overflowuid fs_overflowgid __cond_resched_lock; do
    grep -Fxq "EXPORT_SYMBOL($sym);" fs/zircon_ext4.c
done
echo 'obj-y += zircon_ext4.o' >>fs/Makefile
