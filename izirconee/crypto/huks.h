// SPDX-License-Identifier: GPL-2.0-only
#ifndef IZ_CRYPTO_HUKS_H
#define IZ_CRYPTO_HUKS_H

#include <stddef.h>
#include <stdint.h>

// Return 0 only after successful generation, provider validation and complete
// HUKS serialization. Failure leaves the caller's output unmodified.
int iz_rsa_generate(uint32_t bits, uint8_t *material, size_t capacity, size_t *written);

#endif
