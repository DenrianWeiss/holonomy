#!/bin/sh
set -eu
tar xzf /source.tar.gz ./kernel/kernel/linux-6.6-lts
cd kernel/kernel/linux-6.6-lts
export ARCH=arm64 USE_HM_KERNEL=true
scripts/kconfig/merge_config.sh -m arch/arm64/configs/hisi_chengdu_defconfig arch/arm64/configs/hm_chengdu_overlay_defconfig > /tmp/merge.log
scripts/config --disable TRANSPARENT_HUGEPAGE --disable SAMPLE_LDK_EXTRA_HEAD --disable LCD_KIT_DRIVER --disable STACKPROTECTOR --disable FTRACE --disable KASAN --disable KCSAN --disable UBSAN --disable TRACEPOINTS --enable MODULES
make olddefconfig
grep -E '^CONFIG_(LIBLINUX|HKIP_PRMEM|TRANSPARENT_HUGEPAGE)=' .config
grep -qx 'CONFIG_LIBLINUX=y' .config
cp /liblinux/arch/liblinux/mm/init.c arch/liblinux/mm/init.c
cp /liblinux/arch/liblinux/mm/memory.c arch/liblinux/mm/memory.c
cp /liblinux/arch/liblinux/kernel/nohz.c arch/liblinux/kernel/nohz.c
sh /port/context-kbuild.sh
# Fuchsia uses x18 for the shadow call stack across PAL callbacks.
export KCFLAGS="-ffixed-x18 -I$PWD/arch/liblinux/security -I$PWD/arch/liblinux/net -I$PWD/arch/liblinux/kernel/sched"
if [ "${FULL_BUILD:-0}" = 1 ]; then
    echo "CFLAGS_misc.o += -include /port/vfs-kbuild.h -ffunction-sections -fdata-sections" >>arch/liblinux/fs/Makefile
else
    echo "CFLAGS_misc.o += -include /port/vfs-static.h -ffunction-sections -fdata-sections" >>arch/liblinux/fs/Makefile
    echo "CFLAGS_core.o += -include /port/sched-kbuild.h -ffunction-sections -fdata-sections" >>arch/liblinux/kernel/sched/Makefile
fi
export FL_ACCESS="-include /port/uaccess-kbuild.h -ffunction-sections -fdata-sections"
make -j6 CFLAGS_uaccess.o="$FL_ACCESS" arch/liblinux/lib/uaccess.o
mkdir -p /result
cp arch/liblinux/lib/uaccess.o /result/
cp .config /result/config
nm -u arch/liblinux/lib/uaccess.o
make -j6 -k CFLAGS_uaccess.o="$FL_ACCESS" arch/liblinux/ > /result/arch.log 2>&1 || status=$?
find arch/liblinux -name '*.o' -type f | sort > /result/objects
wc -l /result/objects
grep -m8 'error:' /result/arch.log || true
if [ "${status:-0}" = 0 ]; then
    xargs ar rcs /tmp/liblinux-arch.a < /result/objects
    cp /tmp/liblinux-arch.a /result/
    ar t /tmp/liblinux-arch.a | wc -l
    ld -r --whole-archive /tmp/liblinux-arch.a --no-whole-archive -o /tmp/combined.o
    nm -u /tmp/combined.o | awk '$1=="U"{print $2}' | sort -u > /result/external
    nm -u /tmp/liblinux-arch.a | awk '$1=="U"{print $2}' | sort -u > /result/imports
fi
exit ${status:-0}
