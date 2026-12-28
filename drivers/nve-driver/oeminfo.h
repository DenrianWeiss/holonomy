// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// VOL AL00 HarmonyOS 7.0, plat/chengdu/plat_partition_ohos.h, LU5 p8.
// Partition-relative offsets; the neighboring secure_storage starts at 113 MiB.
#define FL_OEMINFO_BYTES (96ULL << 20)
#define FL_OEMINFO_PATH "/dev/block/by-name/oeminfo"
#define FL_OEMINFO_BOOT_PATH "/dev/block/bootdevice/by-name/oeminfo"
#define FL_OEMINFO_UID 5004u
#define FL_OEMINFO_DOMAIN "u:r:oeminfo_nvme:s0"
static inline int fl_oem_allowed(unsigned uid, const char *domain) {
    return uid == FL_OEMINFO_UID && domain && !strcmp(domain, FL_OEMINFO_DOMAIN);
}
static inline int fl_oem_seek(uint64_t pos, int64_t delta, unsigned whence, uint64_t *out) {
    if (whence > 2)
        return -EINVAL;
    uint64_t base = whence == 0 ? 0 : whence == 1 ? pos : FL_OEMINFO_BYTES;
    if (base > FL_OEMINFO_BYTES || (delta < 0 ? -(uint64_t)delta > base :
                                  (uint64_t)delta > FL_OEMINFO_BYTES - base))
        return -EINVAL;
    *out = base + delta;
    return 0;
}
static inline long fl_oem_count(uint64_t pos, size_t count, int writing) {
    if (pos > INT64_MAX)
        return -EINVAL;
    if (!count)
        return 0;
    if (pos >= FL_OEMINFO_BYTES)
        return writing ? -ENOSPC : 0;
    return count > FL_OEMINFO_BYTES - pos ? FL_OEMINFO_BYTES - pos : count;
}
static inline int fl_oem_geometry(unsigned op, uint64_t *value) {
    // Linux block/ioctl.c: BLKGETSIZE counts 512-byte units regardless
    // of logical block size. The virtual medium uses one 4 KiB page per block.
    switch (op) {
    case 0x1260: *value = FL_OEMINFO_BYTES / 512; return 8;
    case 0x80081272: *value = FL_OEMINFO_BYTES; return 8;
    case 0x1268: case 0x1278: case 0x127b: *value = 4096; return 4;
    case 0x125e: case 0x1279: case 0x127a: *value = 0; return 4;
    default: return -ENOTTY;
    }
}
