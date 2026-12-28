// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "companion_abi.h"
#include "../tee.h"

// Companion trusted backend. All persistent state lives behind a provider so
// the simulator can use an in-memory store and the Fuchsia/QEMU build can use
// the controlled hub_tee_object channel.

enum fl_companion_role {
    FL_CO_ROLE_HOST = 1,
    FL_CO_ROLE_COMPANION = 2,
};

enum fl_companion_auth_operation {
    FL_CO_AUTH_PAIR_HOST = 1,
    FL_CO_AUTH_PAIR_COMPANION = 2,
    FL_CO_AUTH_TOKEN_ISSUE_HOST = 3,
    FL_CO_AUTH_TOKEN_ISSUE_COMPANION = 4,
    FL_CO_AUTH_TOKEN_AUTH_HOST = 5,
    FL_CO_AUTH_TOKEN_AUTH_COMPANION = 6,
};

struct fl_companion_auth_request {
    uint32_t operation;
    uint32_t pad;
    struct fl_co_device_key hostDevice;
    struct fl_co_device_key companionDevice;
    uint64_t templateId;
    uint32_t bindingId;
    uint32_t pad2;
    uint64_t tokenId;
    uint64_t scheduleId;
    uint64_t now;
};

// ATL/ESL must come from the mandatory authorize callback. A NULL callback or
// a non-zero return denies the operation.
struct fl_companion_auth_decision {
    int32_t atl;
    int32_t esl;
};

struct fl_companion_provider {
    void *context;
    // Required: injectable entropy, monotonic seconds, and atomic-object store.
    int (*random)(void *context, void *out, size_t size);
    uint64_t (*monotonic_seconds)(void *context);
    int (*load)(void *context, const void *id, size_t id_size,
                void *out, size_t *out_size);
    int (*create)(void *context, const void *id, size_t id_size,
                  const void *data, size_t size);
    int (*replace)(void *context, const void *id, size_t id_size,
                   const void *data, size_t size);
    int (*destroy)(void *context, const void *id, size_t id_size);
    // Mandatory for pairing/token operations: peer identity trust and ATL/ESL.
    int (*trust_peer)(void *context, int role,
                      const struct fl_co_device_key *device,
                      const uint8_t identity_public_key[65]);
    int (*authorize)(void *context,
                     const struct fl_companion_auth_request *request,
                     struct fl_companion_auth_decision *decision);
};

struct fl_companion;

int fl_companion_init(struct fl_companion **out,
                      const struct fl_companion_provider *provider);
void fl_companion_close(struct fl_companion *companion);
TEEC_Result fl_companion_dispatch(struct fl_companion *companion,
                                  uint32_t command, TEEC_Operation *operation);
int fl_companion_identity_public(struct fl_companion *companion, int role,
                                 uint8_t public_key[65]);

// Explicit unbind/removal management. Replacement is performed by the 2003
// begin-add-host-binding flow; these cover out-of-band removal.
TEEC_Result fl_companion_unbind_binding(struct fl_companion *companion,
                                        uint32_t binding_id);
TEEC_Result fl_companion_remove_companion(struct fl_companion *companion,
                                          uint64_t template_id);

// Default Fuchsia/QEMU persistence, random and monotonic clock provider. The
// trust/authorize callbacks remain NULL and must be installed by the caller.
void fl_companion_default_provider(struct fl_companion_provider *provider,
                                   void *context);

// Lazy QEMU entry point. hub_tee_object is a weak symbol on __Fuchsia__/FL_CHILD.
void fl_companion_qemu_install(const struct fl_companion_provider *provider);
TEEC_Result fl_companion_qemu_dispatch(uint32_t command, TEEC_Operation *operation);
void fl_companion_qemu_stop(void);
