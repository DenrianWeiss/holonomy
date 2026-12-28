// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/account_snapshot.h>
#include <stdlib.h>
#ifdef __Fuchsia__
#include <zircon/syscalls.h>
#else
#include <time.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

const TEEC_UUID fl_huks_uuid = {0x49fbc428, 0xaf44, 0x11ec,
                               {0xb9,0x09,0x02,0x42,0xac,0x12,0x00,0x02}};
const TEEC_UUID fl_account_uuid = {0xedab8b4f, 0x3bfd, 0x486d,
                                  {0x86,0x3c,0xca,0x04,0x74,0x4e,0x49,0xd0}};
const TEEC_UUID fl_companion_uuid = {0xd15b3401, 0x4f51, 0x4915,
                                    {0xa4,0x5f,0xa2,0xde,0x78,0x41,0xd0,0xfb}};

TEEC_Result fl_service_open(TEEC_Context *c, TEEC_Session *s, enum fl_service_kind service,
                            TEEC_Operation *op, uint32_t *origin) {
    enum app_kind kind;
    switch (service) {
    case FL_HUKS: kind = HUKS_APP; break;
    case FL_ACCOUNT: kind = ACCOUNT_APP; break;
    case FL_COMPANION: kind = COMPANION_APP; break;
    default: return TEEC_ERROR_BAD_PARAMETERS;
    }
    return allocate_session(c, s, app_uuid(kind), TEEC_LOGIN_IDENTIFY, NULL, op, origin, kind);
}

#include "huks/params.c"
#include "huks/crypto/crypto.c"
#include "huks/crypto/rsa.c"
#include "huks/key.c"
#include "huks/attest.c"
#include "huks/commands.c"
#include "huks/operations.c"
#include "huks/software.c"

#include "account_sha256.c"
#include "account_auth.c"
#include "account_ta.c"
#include "account_qemu.c"
#include "account-service.inc"

#include "companion/companion_crypto.c"
#include "companion/companion_store.c"
#include "companion/companion.c"
#include "companion/companion_qemu.c"

static TEEC_Result companion_dispatch(struct session *s, uint32_t cmd, TEEC_Operation *op) {
    (void)s;
    if (!fl_companion_command(cmd))
        return TEEC_ERROR_NOT_SUPPORTED;
    if (!op || op->paramTypes != FL_COMPANION_TYPES)
        return TEEC_ERROR_BAD_PARAMETERS;
    return fl_companion_qemu_dispatch(cmd, op);
}
