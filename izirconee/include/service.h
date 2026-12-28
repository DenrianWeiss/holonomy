// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee_store.h"
#include <zircon/types.h>
struct config {
    uint8_t key[32];
    uint32_t provision, roles;
};
int iz_serve(zx_handle_t, unsigned);
int iz_disk_start(struct tee_block *);
int iz_disk_stop(void);
int iz_start(struct config *cfg);
int iz_stop(void);
extern struct tee_store *volume;
