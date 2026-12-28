#!/bin/sh
set -eu
cd /build/kernel/kernel/linux-6.6-lts
export ARCH=arm64 USE_HM_KERNEL=true
sh /port/layout.sh
sh /port/worker-bind.sh
cp /port/dmabuf_hooks.c arch/liblinux/drivers/
echo 'obj-y += dmabuf_hooks.o' >> arch/liblinux/drivers/Makefile
if [ "${FL_VARIANT:-}" != verity ]; then
    cp /port/usb_audio_hooks.c arch/liblinux/drivers/
    echo 'obj-y += usb_audio_hooks.o' >>arch/liblinux/drivers/Makefile
fi

# Omit HongMeng's sample devhost entry and SoC-only driver trees.
# Zircon supplies PAL entry points and owns the display device.
# Keep the portable RPMsg core. The HiSilicon ISP transport requires
# an unpublished header and a board-specific remote processor.
# The modem Makefile demands an OBB product even before object filtering.
# Omit its directory on Zircon, which has no Huawei baseband.
sed -i '/^obj-y += communication\/$/d' drivers/Makefile
echo "CFLAGS_misc.o += -include /port/core-vfs.h" >>arch/liblinux/fs/Makefile
awk -f /port/portable.awk arch/liblinux/scripts/gen_liblinux_6_6_objs.txt >arch/liblinux/scripts/zircon_objs.txt
if [ "${FL_VARIANT:-}" = verity ]; then
    cp /liblinux/arch/liblinux/net/fl_ether.c arch/liblinux/net/
    echo 'obj-y += fl_ether.o' >>arch/liblinux/net/Makefile
    grep -qx CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y .config
    grep -qx CONFIG_IOMEM_LEDGER=y .config
    grep -qx CONFIG_FREEZER=y .config
    grep -qx CONFIG_HCK_VENDOR_HOOKS=y .config
    grep -qx CONFIG_INTERVAL_TREE=y .config
    grep -qx CONFIG_HW_FL_PROTCOL=y .config
    grep -Fx 'drivers/hwnet/fltp/%' arch/liblinux/scripts/gen_liblinux_6_6_objs.txt >>arch/liblinux/scripts/zircon_objs.txt
    echo 'samples/ldk/ldk_stat.o' >>arch/liblinux/scripts/zircon_objs.txt
    # Reuse the unmodified notifier heads without their SPMI hardware drivers.
    input=platform_source/basicplatform/drivers/input
    cp "$input/misc/powerkey_event.c" "$input/keyboard/keypad_pmic_event.c" /port/input_keys.c samples/ldk/
    for obj in powerkey_event keypad_pmic_event input_keys; do
        echo "obj-y += $obj.o" >>samples/ldk/Makefile
        echo "samples/ldk/$obj.o" >>arch/liblinux/scripts/zircon_objs.txt
    done
    # Keep the existing ordinary stack provider. Only replace the transport
    # of the missing ArkTS variant, preserving Huawei's ioctl validation.
    zrh=samples/ldk/vendor/zrhung
    sed '/^int __override xcollie_get_stack(/,/^}/d' "$zrh/zrhung_config.c" >samples/ldk/zircon_arkts.c
    grep -q '^int xcollie_get_stack_arkts(' samples/ldk/zircon_arkts.c
    echo "CFLAGS_zircon_arkts.o += -I$PWD/$zrh" >>samples/ldk/Makefile
    echo 'obj-y += zircon_arkts.o' >>samples/ldk/Makefile
    echo 'samples/ldk/zircon_arkts.o' >>arch/liblinux/scripts/zircon_objs.txt
    # Zircon supplies nanoseconds directly. Cycle counters must remain in
    # the units of the active Linux clocksource, including early jiffies.
    cp /port/zircon_rtc.c samples/ldk/
    sed -i '/liblinux_clock_gettime_init();/d
/pmu_rtc_synctime(data.rtc_lastts, data.rtc_offset);/d
/tk->tkr_mono.cycle_last =/i\	tdata->cycle_last = tk->tkr_mono.clock->read(tk->tkr_mono.clock);
' samples/ldk/time_sync.c
    grep -q 'tdata->cycle_last = tk->tkr_mono.clock' samples/ldk/time_sync.c
    echo 'obj-y += zircon_rtc.o' >>samples/ldk/Makefile
    printf '%s\n' samples/ldk/time_sync.o samples/ldk/zircon_rtc.o >>arch/liblinux/scripts/zircon_objs.txt
    # Original providers for liblinux memory latency, VT and low mmap policy.
    printf '%s\n' platform_source/cee/drivers/qos/platform_qos.o \
        drivers/video/console/dummycon.o security/min_addr.o >>arch/liblinux/scripts/zircon_objs.txt
    sh /port/dma-ops.sh
    sh /port/sysctl-data.sh
    sh /port/vip-worker.sh
    printf '%s\n' samples/ldk/zircon_dma_ops.o samples/ldk/zircon_sysctl.o \
        samples/ldk/zircon_vip.o >>arch/liblinux/scripts/zircon_objs.txt
    sh /port/exit-info.sh
    grep -Fx 'drivers/kill_info_detector/%' arch/liblinux/scripts/gen_liblinux_6_6_objs.txt >>arch/liblinux/scripts/zircon_objs.txt
    sh /port/dac.sh
    sh /port/netlog.sh
    sh /port/net-proc.sh
    sh /port/memcheck.sh
    sh /port/boot-detector.sh
    sh /port/limits.sh
    printf '%s\n' samples/ldk/zircon_boot_detector.o samples/ldk/zircon_limits.o >>arch/liblinux/scripts/zircon_objs.txt
    echo "samples/ldk/zircon_dac.o" >>arch/liblinux/scripts/zircon_objs.txt
    sh /port/ldk-mm.sh
    echo 'samples/ldk/zircon_mm.o' >>arch/liblinux/scripts/zircon_objs.txt
    # Restore the system heap, accounting and reclaim providers. Leave
    # board-only carveout, camera and secure heap drivers to the board.
    heap=platform_source/basicplatform/drivers/dma-buf
    echo 'platform_source/basicplatform/drivers/cmdline/dfx_cmdline_parse.o' >>arch/liblinux/scripts/zircon_objs.txt
    echo 'platform_source/basicplatform/drivers/secmem/mm_sec_alloc.o' >>arch/liblinux/scripts/zircon_objs.txt
    for obj in mm/% heaps/mm_heap_helpers.o heaps/mm_system_heap.o page_pool.o dma_heap_hisi.o \
               dmabuf_quickscan/% dmabuf_reclaim/% dmabuf_reclaim_dev/%; do
        echo "$heap/$obj" >>arch/liblinux/scripts/zircon_objs.txt
    done
    # The upstream Clang intrinsics have different names in GCC.
    if grep -qx CONFIG_CC_IS_GCC=y .config; then
        echo 'CFLAGS_dmabuf_diff_write.o += -D__builtin_arm_crc32cb=__builtin_aarch64_crc32cb -D__builtin_arm_crc32cw=__builtin_aarch64_crc32cw' >> "$heap/dmabuf_reclaim/Makefile"
    fi
    echo "lib/interval_tree.o" >>arch/liblinux/scripts/zircon_objs.txt
    # The original provider already exports the USB audio tracepoints.
    # Drop only companion headers for the omitted Huawei UFS transport.
    hooks=platform_source/basicplatform/drivers/hck/vendor_hooks
    sed -i '/linux\/hck\/ufs\//d; /hck_mas_ufs_gear_ctrl.h/d; /hck_ufshcd.h/d; /hck_vh_hufs_queuecommand/d' "$hooks.c"
    echo "$hooks.o" >>arch/liblinux/scripts/zircon_objs.txt
    echo 'samples/ldk/iofast.o' >>arch/liblinux/scripts/zircon_objs.txt
    echo 'samples/ldk/freezer.o' >>arch/liblinux/scripts/zircon_objs.txt
    # Forward the same freeze/thaw transition to the Zircon PAL.
    sed -i '/^void suspend_system_proc_freeze(bool freeze)$/i extern void fl_freezer_request(bool freeze);
    /^void suspend_system_proc_freeze(bool freeze)$/,/^}/ {
        /^}/i fl_freezer_request(freeze);
    }' samples/ldk/freezer.c
    grep -q 'fl_freezer_request(freeze);' samples/ldk/freezer.c
    ledger=platform_source/basicplatform/mm/iomem_ledger.o
    grep -Fx "$ledger" arch/liblinux/scripts/gen_liblinux_6_6_objs.txt >>arch/liblinux/scripts/zircon_objs.txt
    if [ "${FL_CODE_SIGN:-0}" = 1 ]; then
        echo 'fs/code_sign/%' >>arch/liblinux/scripts/zircon_objs.txt
        # Kbuild filters real-obj-y after expanding ecdsa_generic.o.
        # Retain the vendor X.509 verifier and its ASN.1 decoder on Zircon.
        for key in CRYPTO_ECC CRYPTO_ECDSA; do grep -qx "CONFIG_$key=y" .config; done
        printf '%s\n' crypto/ecc.o crypto/ecdsa.o crypto/ecdsasignature.asn1.o >>arch/liblinux/scripts/zircon_objs.txt
        if grep -qx 'CONFIG_CRYPTO_SHA2_ARM64_CE=y' .config; then
            grep -q '^sha2-ce-y := sha2-ce-glue.o sha2-ce-core.o' arch/arm64/crypto/Makefile
            printf '%s\n' arch/arm64/crypto/sha2-ce.o \
                arch/arm64/crypto/sha2-ce-glue.o arch/arm64/crypto/sha2-ce-core.o \
                >>arch/liblinux/scripts/zircon_objs.txt
            grep -qx arch/arm64/crypto/sha2-ce-glue.o arch/liblinux/scripts/zircon_objs.txt
            cp /port/zircon_sha256.c lib/crypto/fl_sha256_block.c
            echo 'obj-y += fl_sha256_block.o' >>lib/crypto/Makefile
            echo 'lib/crypto/fl_sha256_block.o' >>arch/liblinux/scripts/zircon_objs.txt
            grep -qx lib/crypto/fl_sha256_block.o arch/liblinux/scripts/zircon_objs.txt
        fi
    fi
    # Kconfig alone does not select objects in the liblinux filtered build.
    sh /port/ext4-config.sh
    if [ "${FL_FSCRYPT:-0}" = 1 ]; then
        grep -qx CONFIG_FS_ENCRYPTION=y .config
        printf '%s\n' 'fs/crypto/%' crypto/cts.o crypto/ecb.o >>arch/liblinux/scripts/zircon_objs.txt
        # The original liblinux filter excluded fs/crypto and supplied
        # fallback symbols. Only remove them in the encrypted build.
        sed -i '/^LIBLINUX_EXPORTED_UNIMPL(fscrypt_enqueue_decrypt_work);$/d
/^LIBLINUX_EXPORTED_UNIMPL_RET(fscrypt_decrypt_pagecache_blocks, int, -ENOSYS);$/d
/^LIBLINUX_UNIMPL(fscrypt_sb_free);$/d' arch/liblinux/fs/unimpl.c
    fi
    for fs in 'fs/verity/%' 'fs/ext4/%' 'fs/jbd2/%' 'fs/mbcache.o' \
              'fs/quota/%' 'fs/iomap/%' 'fs/zircon_ext4.o'; do
        echo "$fs" >>arch/liblinux/scripts/zircon_objs.txt
    done
    sed -i '/^LIBLINUX_UNIMPL_6_6(fsverity_enqueue_verify_work);$/d
/^LIBLINUX_UNIMPL_RET_6_6(fsverity_verify_blocks, bool, false);$/d' arch/liblinux/fs/unimpl.c
fi
cp arch/liblinux/scripts/zircon_objs.txt /result/selection.txt
export KBUILD_LIBLINUX_FILTER_OBJS=1 LIBLINUX_FILTER_OBJS=zircon_objs.txt
# Fuchsia uses x18 for the shadow call stack across PAL callbacks.
export KCFLAGS="-ffixed-x18 -I$PWD/drivers/usb/host -I$PWD/drivers/platform_drivers/ap/platform/chengdu -I$PWD/arch/liblinux/security -I$PWD/arch/liblinux/net -I$PWD/arch/liblinux/kernel/sched"
build() {
    make -k -j6 CFLAGS_uaccess.o="-include /port/uaccess-kbuild.h -ffunction-sections -fdata-sections" "$@"
}
# Preserve a relocatable object archive even when the final kernel link fails.
# Use fresh result names per run so stale vmlinux output cannot pass an audit.
for f in vmlinux vmlinux.o vmlinux.ovsyms vmlinux.imports vmlinux.objects kernel-objects.tar.gz partial.objects partial-objects.tar.gz; do
    if [ -f "/result/$f" ]; then mv "/result/$f" "/result/$f.previous"; fi
done
status=0
build vmlinux > /result/full.log 2>&1 || status=$?
if [ -f arch/arm64/kernel/vmlinux.lds ]; then cp arch/arm64/kernel/vmlinux.lds /result/; fi
if [ -s vmlinux.o ]; then
    cp vmlinux.o /result/
    nm -u vmlinux.o | awk '$1=="U"{print $2}' | sort -u > /result/vmlinux.imports
fi
if [ -s vmlinux.ovsyms ]; then cp vmlinux.ovsyms /result/; fi
if [ -s vmlinux.a ]; then
    ar t vmlinux.a > /result/vmlinux.objects
    wc -l /result/vmlinux.objects
    tar -czf /result/kernel-objects.tar.gz -T /result/vmlinux.objects
elif [ "$status" != 0 ]; then
    # A failed subdirectory prevents creation of vmlinux.a. Retain only
    # target objects, under distinct names, for partial dependency analysis.
    find arch/liblinux arch/arm64 block certs crypto io_uring virt drivers fs init ipc kernel lib mm net security sound \
        -type f -name '*.o' ! -name '.*' | awk -f /port/portable.awk | LC_ALL=C sort > /result/partial.objects
    tar -czf /result/partial-objects.tar.gz -T /result/partial.objects
fi
if [ "$status" != 0 ]; then
    grep -m12 -E 'error:|Error [12]|No rule to make' /result/full.log || true
    tail -15 /result/full.log
    exit "$status"
fi
if [ "${FL_CODE_SIGN:-0}" = 1 ]; then
    nm vmlinux | grep -q ' [Tt] sha256_block_data_order$'
fi
cp vmlinux /result/
