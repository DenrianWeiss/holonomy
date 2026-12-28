// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "../keymgr/local_key.h"

// Host-only development provider. No HUKS aliases or hardware attestation.
// The issuer is one explicit, self-signed public CA in DER. The returned
// signer owns a fresh P-256 key, and the CSR is DER. Neither the private
// key nor the issuer's private key crosses this API.
int fl_dev_signer_create(const unsigned char *issuer, size_t issuer_len,
                         struct fl_local_signer *out, unsigned char *csr, size_t *capacity);
