// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "usb-view.h"
#include <zircon/types.h>
// Supervisor-private, fixed-size requests over the same authenticated hub
// connection as configfs. No guest pointer crosses into the hub.
enum {
    FFS_MOUNT = 0x100, FFS_UNMOUNT, FFS_INFO, FFS_OPEN, FFS_CONTROL, FFS_EVENTS,
    FFS_STREAM, FFS_LINK, FFS_UNLINK, FFS_UDC_SET, FFS_UDC_GET, FFS_READLINK, FFS_QUERY,
    FFS_LAST
};
enum { FFS_ROOT, FFS_ZERO, FFS_ONE, FFS_TWO, FFS_STRIDE, FFS_UDC = 8 };
enum { FFS_BIND, FFS_UNBIND, FFS_ENABLE, FFS_DISABLE };
struct ffs_options {
    uint32_t uid, gid, rmode, fmode, no_disconnect;
};
struct ffs_info {
    struct ffs_options opts;
    uint32_t ready, bound, enabled, address, interface_id;
    uint8_t desc[2][7];
};
struct ffs_event { uint8_t setup[8], type, pad[3]; };
_Static_assert(sizeof(struct ffs_event) == 12, "linux/usb/functionfs.h");
int hub_ffs(struct fl_usb_op *, zx_handle_t *);
// A board can own the entire function through this provider. FFS_OPEN returns
// a waitable lease, FFS_STREAM a supervisor-only socket to its bulk transport.
// Return Linux errors as-is. Never fall through to the virtual controller.
int fl_board_functionfs(const unsigned ids[3], const char *domain, struct fl_usb_op *,
                        zx_handle_t *) __attribute__((weak));
