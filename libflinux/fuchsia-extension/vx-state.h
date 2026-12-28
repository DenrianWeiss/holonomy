// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Shared, demand-paged virtual /dev and /sys state living in the shared
// task_table VMO. All supervisors of the guest observe the same modes,
// ownership, attribute strings, char windows and ioctl counters.
enum {
    VX_DEV_STATE_MAX = 256,
    VX_FS_STATE_MAX = 4096,
    VX_DIR_STATE_MAX = 512,
    VX_WIN_SIZE = 2048,
    VX_STR_CAP = 192,
    VX_LABEL_CAP = 96
};
enum { VX_F_OWNER = 1u, VX_F_STR = 2u, VX_F_LABEL = 4u };

struct vx_meta {
    _Atomic uint64_t owner; // uid | (gid << 32), valid when VX_F_OWNER
    _Atomic uint32_t mode;  // full st_mode override; 0 selects table default
    _Atomic uint32_t flags;
    _Atomic uint32_t lock;  // guards str/selinux and window ring updates
    _Atomic uint32_t value;
    _Atomic uint32_t str_len;
    _Atomic uint32_t rpos, wpos; // TUN packet ring positions
    _Atomic uint64_t open_count, read_count, write_count, ioctl_count, last_cmd, last_arg;
    char str[VX_STR_CAP];
    char selinux[VX_LABEL_CAP];
};
