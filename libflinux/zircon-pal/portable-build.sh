#!/bin/sh
# Use the normal full tree preparation, then resolve dependencies using
# the vendor Kconfig. Keep generic thermal, networking and CMA.
set -eu
FULL_BUILD=1 sh /port/kbuild.sh
cd /build/kernel/kernel/linux-6.6-lts
export ARCH=arm64 USE_HM_KERNEL=true
# The full kernel runs multiple Zircon threads per logical CPU. Replace
# HongMeng's scheduler-assisted check/increment in the disposable tree.
if [ "${FL_VARIANT:-}" = verity ]; then
    header=arch/liblinux/include/asm/preempt.h
    grep -q '__preempt_disabled\[cpu\]++' "$header"
    sed -i '/^static __always_inline void __preempt_process_disable(/,/^static __always_inline void __preempt_count_add(/c\
#include "/port/preempt-guard.h"\
static __always_inline void __preempt_count_add(int val)' "$header"
    grep -q 'preempt-guard.h' "$header"
    ! grep -q '__preempt_disabled\[cpu\]++' "$header"
fi
cp .config /result/before
scripts/config --disable IPA_THERMAL --disable GPU_IPA_THERMAL --disable LDK_THERMAL \
    --disable POWER_DUBAI --disable HUAWEI_DUBAI --disable HW_CLOUD_NETWORK \
    --disable MM_CMA_DEBUG --disable LIBLINUX_HMTRACEFS --disable LIBLINUX_HMTRACE
case "${FL_VARIANT:-portable}" in
    verity) sh /port/net-config.sh ;;
    virt|net) sh "/port/$FL_VARIANT-config.sh" ;;
esac
make olddefconfig >/result/config.log 2>&1
if [ "${FL_CODE_SIGN:-0}" = 1 ]; then
    test "$FL_VARIANT" = verity
    sh /trial/prepare.sh
    if [ "${FL_FSCRYPT:-0}" = 1 ]; then
        # Keep the policy signing profile. Resolve the complete vendor
        # dependency chain for ext4's software fscrypt implementation.
        scripts/config --enable FS_ENCRYPTION
        make olddefconfig >/result/fscrypt-config.log 2>&1
        for key in FS_ENCRYPTION FS_ENCRYPTION_ALGS KEYS SECURITY_CODE_SIGN HCK \
            FS_VERITY_BUILTIN_SIGNATURES CRYPTO_AES CRYPTO_XTS CRYPTO_CTS \
            CRYPTO_CBC CRYPTO_ECB CRYPTO_HMAC CRYPTO_SHA512 CRYPTO_LIB_SHA256; do
            grep -qx "CONFIG_$key=y" .config
        done
    fi
fi
cp .config /result/config
scripts/diffconfig /result/before /result/config >/result/diff
for key in LIBLINUX THERMAL NET CMA; do grep -qx "CONFIG_$key=y" .config; done
if [ "${FL_VARIANT:-}" = virt ] || [ "${FL_VARIANT:-}" = net ] || [ "${FL_VARIANT:-}" = verity ]; then
    for key in DMA_OPS IOMMU_API VIRTIO_IOMMU; do grep -qx "CONFIG_$key=y" .config; done
    grep -qx '# CONFIG_MM_IOMMU is not set' .config
fi
if [ "${FL_VARIANT:-}" = net ] || [ "${FL_VARIANT:-}" = verity ]; then
    for key in INET IPV6 NETFILTER BPF; do grep -qx "CONFIG_$key=y" .config; done
    grep -qx '# CONFIG_HW_PACKET_FILTER_BYPASS is not set' .config
fi
exec sh /port/core-build.sh
