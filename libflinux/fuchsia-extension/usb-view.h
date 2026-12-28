// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>
#include <errno.h>

// Only fixed kernel paths. No UDC binding, host paths, block backing files
// or user-provided path components are accepted by the kernel supervisor.
enum { USB_LOOKUP, USB_MKDIR, USB_READ, USB_WRITE, USB_LIST, USB_OS_LINK };
enum { USB_DIR, USB_CREATE, USB_ATTR, SYS_NET_DIR };
struct fl_usb_op {
    uint32_t node, action, len, next;
    uint64_t offset;
    unsigned char bytes[1024];
};
#define G "/config/usb_gadget/g1"
static const struct { const char *path; unsigned type; } fl_usb_nodes[] = {
    {"/sys/bus/usb/devices", USB_DIR},
    {"/config", USB_DIR}, {"/config/usb_gadget", USB_DIR}, {G, USB_CREATE},
    {G "/configs", USB_DIR}, {G "/configs/b.1", USB_CREATE},
    {G "/strings", USB_DIR}, {G "/strings/0x409", USB_CREATE},
    {G "/configs/b.1/strings", USB_DIR}, {G "/configs/b.1/strings/0x409", USB_CREATE},
    {G "/functions", USB_DIR}, {G "/functions/ffs.adb", USB_CREATE},
    {G "/functions/ffs.hdc", USB_CREATE}, {G "/functions/mass_storage.usb", USB_CREATE},
    {G "/os_desc", USB_DIR}, {G "/idVendor", USB_ATTR}, {G "/idProduct", USB_ATTR},
    {G "/bcdUSB", USB_ATTR}, {G "/bcdDevice", USB_ATTR},
    {G "/os_desc/use", USB_ATTR}, {G "/os_desc/qw_sign", USB_ATTR},
    {G "/os_desc/b_vendor_code", USB_ATTR}, {G "/configs/b.1/MaxPower", USB_ATTR},
    {G "/strings/0x409/manufacturer", USB_ATTR}, {G "/strings/0x409/product", USB_ATTR},
    {G "/strings/0x409/serialnumber", USB_ATTR},
    {G "/configs/b.1/strings/0x409/configuration", USB_ATTR},
    // Fixed names from the commercial USB configuration. Native configfs
    // resolves the function driver and returns its error if unavailable.
    {G "/functions/hw_acm.hw_acm_modem", USB_CREATE},
    {G "/functions/hw_acm.hw_acm_PCUI", USB_CREATE},
    {G "/functions/hw_acm.hw_acm_DIAG", USB_CREATE},
    {G "/functions/f_generic.mtp", USB_CREATE},
    {G "/functions/f_generic.ptp", USB_CREATE},
    // Use the same bounded kernfs iterator for the physical and class views.
    {"/sys/class/net", SYS_NET_DIR},
    {"/sys/devices/virtual/net", SYS_NET_DIR}
};
#undef G
#define FL_USB_COUNT (sizeof fl_usb_nodes / sizeof *fl_usb_nodes)
static inline int fl_net_dir(unsigned node) {
    return node < FL_USB_COUNT && fl_usb_nodes[node].type == SYS_NET_DIR;
}
static inline int fl_usb_index(const char *path) {
    if (strncmp(path, "/config", 7) && strncmp(path, "/sys/bus/usb/", 13) &&
        strcmp(path, "/sys/class/net") && strcmp(path, "/sys/devices/virtual/net"))
        return -1;
    for (unsigned i = 0; i < FL_USB_COUNT; ++i)
        if (!strcmp(path, fl_usb_nodes[i].path))
            return (int)i;
    return -1;
}
static inline int fl_usb_validate(const struct fl_usb_op *q) {
    if (q->node >= FL_USB_COUNT || q->len > sizeof q->bytes || q->next ||
        q->offset > INT64_MAX - sizeof q->bytes)
        return -EINVAL;
    unsigned kind = fl_usb_nodes[q->node].type;
    switch (q->action) {
    case USB_LOOKUP: return q->len || q->offset ? -EINVAL : 0;
    case USB_MKDIR: return !q->len && !q->offset && kind == USB_CREATE ? 0 : -EINVAL;
    case USB_READ: return q->len && kind == USB_ATTR ? 0 : -EINVAL;
    case USB_WRITE: return q->len && !q->offset && kind == USB_ATTR ? 0 : -EINVAL;
    case USB_LIST: return q->len && q->offset <= UINT32_MAX && kind != USB_ATTR ? 0 : -EINVAL;
    case USB_OS_LINK: return !q->len && !q->offset &&
        !strcmp(fl_usb_nodes[q->node].path, "/config/usb_gadget/g1/os_desc") ? 0 : -EINVAL;
    default: return -EINVAL;
    }
}
