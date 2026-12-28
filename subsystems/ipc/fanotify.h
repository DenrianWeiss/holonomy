// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
enum hub_fan_op { HF_OPEN, HF_MARK, HF_READ, HF_CLOSE, HF_EVENT, HF_MOVE, HF_HANDLE, HF_AVAILABLE, HF_PERMISSION, HF_ANSWER, HF_CLASS };
enum { HF_OPEN_PERM = 0x10000, HF_ACCESS_PERM = 0x20000, HF_PERMS = 0x30000 };
struct hub_fan_record {
    uint32_t length;
    uint8_t version, reserved;
    uint16_t metadata;
    uint64_t mask;
    int32_t fd, pid;
    uint8_t type, pad;
    uint16_t info;
    uint32_t fsid[2], bytes, format, id[2];
    char name[512];
};
