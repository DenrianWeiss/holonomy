// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <string.h>

// ARM64 HarmonyOS 7 libhmsrv_fs/include/vfs_secfd.h. No guest pointers.
struct fl_permission_data { uint32_t token, bits[64]; };
struct fl_permission_op { uint32_t token, code; uint8_t granted, pad[3]; };
_Static_assert(sizeof(struct fl_permission_data) == 260 && sizeof(struct fl_permission_op) == 12,
               "native permission ioctl layout");
static inline int fl_is_native_token(uint32_t token) {
    return ((token >> 27) & 3u) == 1u;
}
// Native init publishes both categories. Shell is never a native spawner.
static inline int fl_is_boot_token(uint32_t token) {
    return fl_is_native_token(token) || ((token >> 27) & 3u) == 2u;
}
static inline int fl_permission_test(const struct fl_permission_data *data, uint32_t code) {
    if (code >= 64 * 32)
        return -EINVAL;
    return (data->bits[code / 32] >> (code % 32)) & 1u;
}

// Only the VM's init runner owns a writable table. No implicit permissions.
struct fl_native_table { struct fl_permission_data rows[2048]; };
static inline int fl_native_record(struct fl_native_table *table, struct fl_permission_data *row,
                                   int publish) {
    if (!fl_is_boot_token(row->token))
        return -EINVAL;
    struct fl_permission_data *free_row = NULL;
    for (size_t i = 0; i < sizeof table->rows / sizeof *table->rows; ++i) {
        struct fl_permission_data *cur = table->rows + i;
        if (!cur->token && !free_row)
            free_row = cur;
        if (cur->token == row->token) {
            if (!publish)
                *row = *cur;
            else if (memcmp(cur, row, sizeof *row))
                return -EEXIST;
            return 0;
        }
    }
    if (!publish)
        return -ENOENT;
    if (!free_row)
        return -ENOSPC;
    *free_row = *row;
    return 0;
}

// Linux 6.6 drivers/accesstokenid keeps a mutable service-owned table.
// Separate application records from the immutable native boot entries.
enum { FL_HAP_ADD = 0x41044105u, FL_HAP_REMOVE = 0x40044106u, FL_HAP_SET = 0x400c4108u };
struct fl_hap_table { struct fl_permission_data rows[500]; };
static inline int fl_hap_record(struct fl_hap_table *table, struct fl_permission_data *row,
                                unsigned cmd, uint32_t code, unsigned grant) {
    if (!row->token || ((row->token >> 27) & 3) ||
        (cmd && cmd != FL_HAP_ADD && cmd != FL_HAP_REMOVE && cmd != FL_HAP_SET) ||
        (cmd == FL_HAP_SET && (code >= 2048 || grant > 1)))
        return -EINVAL;
    struct fl_permission_data *empty = NULL;
    for (size_t i = 0; i < sizeof table->rows / sizeof *table->rows; ++i) {
        struct fl_permission_data *cur = table->rows + i;
        if (!cur->token && !empty)
            empty = cur;
        if (cur->token != row->token)
            continue;
        if (!cmd)
            *row = *cur;
        else if (cmd == FL_HAP_ADD)
            *cur = *row;
        else if (cmd == FL_HAP_REMOVE)
            memset(cur, 0, sizeof *cur);
        else {
            uint32_t mask = 1u << (code % 32);
            uint32_t *word = &cur->bits[code / 32];
            *word = grant ? *word | mask : *word & ~mask;
        }
        return 0;
    }
    if (cmd == FL_HAP_REMOVE)
        return 0;
    if (cmd != FL_HAP_ADD)
        return -ENODATA;
    if (!empty)
        return -EDQUOT;
    *empty = *row;
    return 0;
}
