// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
enum { IZ_WINDOW=65536, IZ_CAPACITY=16<<20, IZ_HUB_SLOT=240 };
struct iz_io { uint32_t txid, op; uint64_t offset; uint32_t size, reserved; };
struct iz_ack { uint32_t txid; int32_t rc; };
