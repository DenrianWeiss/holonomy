#!/bin/sh
# Run in the disposable Huawei Kbuild tree, before olddefconfig. The generic
# device notifier uses device.dma_ops even without the SoC's MM_IOMMU.
set -eu
sed -i '/^menuconfig LIBLINUX$/a\	select DMA_OPS' arch/liblinux/Kconfig
# The Huawei camera reuse pool lives in the omitted platform_source heap.
# Leave generic CMA and the DMA-BUF framework enabled.
scripts/config --disable DMABUF_HEAPS_SYSTEM_SUPPORT_CMAREUSE \
    --disable HM_SMMU_V3 --disable MM_SMMU_V3 --disable MM_IOMMU \
    --disable MM_IOMMU_LPAE --disable MM_IOMMU_DMA --disable MM_IODOMAIN_API \
    --enable VIRTIO_IOMMU --enable IOMMU_IO_PGTABLE_LPAE \
    --disable HW_WIFIPRO --disable HW_WIFIPRO_PROC --disable HW_WIFIPRO_OPENHARMONY
list=arch/liblinux/scripts/gen_liblinux_6_6_objs.txt
grep -qxF drivers/iommu/virtio-iommu.o "$list" ||
    printf '\ndrivers/iommu/virtio-iommu.o\n' >>"$list"
