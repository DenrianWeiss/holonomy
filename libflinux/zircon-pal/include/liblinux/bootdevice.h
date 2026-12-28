// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Values from platform_include/basicplatform/linux/bootdevice/bootdevice.h.
enum fl_boot_type { FL_BOOT_EMMC, FL_BOOT_UFS, FL_BOOT_SSD, FL_BOOT_NOR, FL_BOOT_UNKNOWN };
struct fl_boot_identity {
    unsigned cid[4];
    char product[41];
    unsigned manufacturer;
};
void set_bootdevice_type(unsigned);
unsigned get_bootdevice_type(void);
void set_bootdevice_cid(unsigned *);
void set_bootdevice_product_name(char *);
void set_bootdevice_manfid(unsigned);
int fl_boot_identity_read(struct fl_boot_identity *);
