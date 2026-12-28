// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"
#include <zircon/types.h>
// One owned capability per client process. No reconnect or implicit fallback.
enum { IZ_ROLE_FBEX = 128, IZ_ROLE_REGISTER = 256 };
int iz_register_uuid(TEEC_Context *ctx, const uint8_t id[16]);
int iz_fbex_create(const uint32_t id[3], uint8_t out[64]);
int iz_fbex_lock(uint32_t single_id);
int iz_bind(zx_handle_t channel);

int iz_bind_lazy(zx_handle_t (*provider)(void));
// Permanent shutdown after all users finish.
void iz_disconnect(void);
