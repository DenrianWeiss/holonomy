#!/bin/sh
# Only in the temporary Huawei source tree. Neither generic target has HIUSB.
set -eu
scripts/config --disable USB_HIUSB --disable USB_HIUSBC --disable HW_GADGET --disable USB_DEVICE_READ_USE_TRYLOCK \
    --disable USB_REPORT_HISI_DMD_LOG --disable CHIP_USB_HOOK
