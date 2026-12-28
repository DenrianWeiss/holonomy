// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

#define FL_NVE_IOCTL 0xc07c4d19u
enum { FL_NVE_WRITE = 0, FL_NVE_READ = 1, FL_NVE_COUNT = 1023 };

struct fl_nve_request {
    uint32_t nv_operation, nv_number;
    char nv_name[8];
    uint32_t valid_size;
    unsigned char nv_data[104];
};

// One store per VM. The caller serializes all accesses. Zero initialization
// selects volatile storage. A board may supply a trusted native transport
// instead. Neither the callback nor its context belongs in a guest message.
struct fl_nve_store {
    int (*board_access)(void *context, struct fl_nve_request *req);
    void *context;
    struct {
        unsigned char capacity;
        unsigned char data[104];
    } items[FL_NVE_COUNT];
};

int fl_nve_access(struct fl_nve_store *store, struct fl_nve_request *req);
