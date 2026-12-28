// SPDX-License-Identifier: GPL-2.0-only
#include "nve.h"
#include <stddef.h>
#define CONFIG_NVE_AP_KERNEL 1
#define _IOWR(t, n, s) (0xc0000000u | (sizeof(s) << 16) | ((t) << 8) | (n))
#include "upstream/nve_ap_kernel_interface.h"
#define FIELD(f) _Static_assert(offsetof(struct fl_nve_request, f) == \
                offsetof(struct opt_nve_info_user, f), #f)
FIELD(nv_operation);
FIELD(nv_number);
FIELD(nv_name);
FIELD(valid_size);
FIELD(nv_data);
_Static_assert(NVEACCESSDATA == FL_NVE_IOCTL, "ARM64 ioctl");
_Static_assert(NV_READ == FL_NVE_READ && NV_WRITE == FL_NVE_WRITE, "operations");
_Static_assert(sizeof(struct fl_nve_request) == sizeof(struct opt_nve_info_user), "layout");
