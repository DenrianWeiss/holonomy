// SPDX-License-Identifier: GPL-2.0-only
// The native configfs supervisor owns creation and content. The task VMO
// records the guest DAC metadata of each validated, fixed-name inode.
#include "usb-view.h"
static struct file usb_files[FL_USB_COUNT];
static int usb_file_id(const struct file *file) {
    uintptr_t d = (uintptr_t)file - (uintptr_t)usb_files;
    return d < sizeof usb_files && !(d % sizeof *file) ? (int)(d / sizeof *file) : -1;
}
_Static_assert(FL_USB_META_START + FL_USB_COUNT <= FL_ALL_DEVICE_MAX, "USB metadata capacity");
