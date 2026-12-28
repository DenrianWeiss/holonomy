// SPDX-License-Identifier: GPL-2.0-only
#include "nve.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>

_Static_assert(sizeof(struct fl_nve_request) == 124, "NVE ioctl size");
_Static_assert(offsetof(struct fl_nve_request, nv_data) == 20, "NVE data offset");

int fl_nve_access(struct fl_nve_store *store, struct fl_nve_request *req) {
    if (!store || !req || req->nv_number >= FL_NVE_COUNT ||
        (req->nv_operation != FL_NVE_READ && req->nv_operation != FL_NVE_WRITE))
        return -EINVAL;

    if (store->board_access) {
        if (req->valid_size > sizeof req->nv_data)
            return -EINVAL;
        struct fl_nve_request io = *req;
        int rc = store->board_access(store->context, &io);
        if (rc)
            return rc < 0 ? rc : -EIO;
        if (io.valid_size > sizeof io.nv_data)
            return -EIO;
        if (req->nv_operation == FL_NVE_READ) {
            req->valid_size = io.valid_size;
            memcpy(req->nv_data, io.nv_data, io.valid_size);
        }
        return 0;
    }

    // Huawei's ramdisk indexes by number, not by the caller's name bytes.
    unsigned i = req->nv_number;
    uint32_t size = req->valid_size;
    unsigned cap = store->items[i].capacity;
    if (!cap) {
        if (req->nv_operation == FL_NVE_READ)
            return -ENODATA;
        // No factory partition exists. Only an explicit first write can
        // establish a record's capacity in this VM.
        if (!size || size > sizeof req->nv_data)
            return -EINVAL;
        store->items[i].capacity = size;
    } else if (!size || size > cap) {
        size = cap;
    }

    if (req->nv_operation == FL_NVE_READ) {
        memcpy(req->nv_data, store->items[i].data, size);
        req->valid_size = size;
    } else {
        memset(store->items[i].data, 0, sizeof store->items[i].data);
        memcpy(store->items[i].data, req->nv_data, size);
    }
    return 0;
}
