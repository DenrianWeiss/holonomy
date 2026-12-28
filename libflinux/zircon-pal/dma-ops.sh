#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The arm64 teardown definition is gated on IOMMU_DMA in this release,
# whereas drivers/base uses ARCH_HAS_TEARDOWN_DMA_OPS.
set -eu
dst=samples/ldk/zircon_dma_ops.c
{
    cat <<'HEADER'
// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/dma-map-ops.h>
#include <linux/iommu.h>

#if defined(CONFIG_ARCH_HAS_TEARDOWN_DMA_OPS) && !defined(CONFIG_IOMMU_DMA) && !defined(CONFIG_MM_IOMMU_DMA)
HEADER
    sed -n '/^void arch_teardown_dma_ops(/,/^}/p' arch/arm64/mm/dma-mapping.c
    cat <<'END'
#endif

/* iommu_device_register() publishes the same pointer as the single-bus
 * iommu_device_register_bus() path, before bus_iommu_probe(). */
void bus_set_iommu_ops(struct bus_type *bus, const struct iommu_ops *ops)
{
	WRITE_ONCE(bus->iommu_ops, ops);
}
END
} >"$dst"
grep -q 'dev->dma_ops = NULL;' "$dst"
grep -q 'bus->iommu_ops = ops;' drivers/iommu/iommu.c
echo 'obj-y += zircon_dma_ops.o' >>samples/ldk/Makefile
