#!/bin/sh
# Keep the standard Linux networking stack. The vendor callback providers
# below are under drivers/hwnet, which is omitted by portable.awk.
set -eu
sh /port/virt-config.sh
scripts/config --disable HW_PACKET_FILTER_BYPASS --disable HW_NETWORK_QOE \
    --disable HW_ICMP_PING_DETECT --disable HW_PACKET_TRACKER --disable APP_ACCELERATOR \
    --disable HW_STEADY_SPEED_STATS --disable STREAM_DETECT --disable STREAM_DETECT_EXT \
    --disable HW_IPV6_TCP_SYNC_COLLEC --disable HW_HIGH_PRIORITY_LABEL --disable HW_BOOSTER \
    --disable HW_WIFI_AMAX --disable CHR_NETLINK_MODULE --disable HW_FL_PROTCOL \
    --disable HW_DPIMARK_MODULE

# The generic board and QEMU do not implement Huawei's packet accelerator.
# Preserve the net variant for comparison with the original offload path.
if [ "${FL_VARIANT:-}" = verity ]; then
    sh /port/storage-config.sh
    sh /port/usb-config.sh
    # No HVGR KMD on QEMU or the generic board. Retain the vendor's
    # generic memcheck implementation and its unsupported-device path.
    scripts/config --disable HISI_GPU
    # No board-specific UFS RPMB interrupt or maintenance FIQ on Zircon.
    scripts/config --disable VENDOR_RPMB --disable DFX_FIQ
    # Neither backend provides Huawei's camera carveout or secure OS
    # dynamic heap service. Keep CMA registration and fail absent pools.
    scripts/config --disable DMABUF_HEAPS_DMA_POOL --disable MEMORY_VLTMM
    # HTP depends on this in-tree transport even on non-Huawei boards.
    scripts/config --enable HW_FL_PROTCOL
    # No Huawei WLAN firmware offload or SoC Last Buffer on either backend.
    scripts/config --disable DPA_PROTO --disable DPA_API --disable DOZE_FILTER --disable MM_LB
fi

if [ "${FL_VARIANT:-}" = verity ]; then
    # Generic board does not expose Huawei SIM, proxy UFS or die sensors.
    scripts/config --disable SIM_ADAPT --disable LIBLINUX_UDK_UFS --disable THERMAL_TSENSOR \
                   --disable THERMAL_GOV_DYNAMIC_INTERVAL_CTRL
    sh /port/dac-groups.sh
    sh /port/guard-config.sh
fi
