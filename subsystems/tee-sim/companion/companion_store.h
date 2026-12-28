// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "companion.h"

#define FL_CO_MAX_USER_KEYS 64u
#define FL_CO_LINK_KEY_SIZE 32u
#define FL_CO_IDENTITY_KEY_SIZE 65u
#define FL_CO_MAX_TOKEN_RECORD 1u

#define FL_CO_DB_MAGIC 0x44434c46u /* "FLCD" */
#define FL_CO_DB_VERSION 1u
#define FL_CO_ID_MAGIC 0x44494346u  /* "FCID" */
#define FL_CO_ID_VERSION 1u

enum fl_co_token_state {
    FL_CO_TOKEN_NONE = 0,
    FL_CO_TOKEN_PENDING = 1,
    FL_CO_TOKEN_ACTIVE = 2,
};

struct fl_co_token_record {
    uint8_t state;
    uint8_t pad[3];
    uint64_t tokenId;
    uint64_t issuedAt;
    uint32_t validity;
    int32_t atl;
    int32_t esl;
    uint32_t requestId;
    uint8_t secret[32];
};

struct fl_co_companion_record {
    uint8_t present;
    uint8_t pending;
    uint8_t pad0[2];
    struct fl_co_companion_status status;
    int32_t hostSubProfileId;
    struct fl_co_device_key hostDeviceKey;
    uint32_t bindingId;
    uint8_t linkKey[FL_CO_LINK_KEY_SIZE];
    uint8_t hostIdentityPub[FL_CO_IDENTITY_KEY_SIZE];
    uint8_t companionIdentityPub[FL_CO_IDENTITY_KEY_SIZE];
    uint32_t seqH2C;
    uint32_t seqC2H;
};

struct fl_co_binding_record {
    uint8_t present;
    uint8_t pending;
    uint8_t isTokenValid;
    uint8_t pad0;
    uint32_t bindingId;
    uint32_t replacedBindingId;
    uint32_t refcount;
    struct fl_co_user_key companionUserKey;
    struct fl_co_device_key hostDeviceKey;
    uint8_t linkKey[FL_CO_LINK_KEY_SIZE];
    uint8_t hostIdentityPub[FL_CO_IDENTITY_KEY_SIZE];
    uint8_t companionIdentityPub[FL_CO_IDENTITY_KEY_SIZE];
    uint32_t seqH2C;
    uint32_t seqC2H;
    struct fl_co_token_record token;
};

struct fl_co_db {
    uint32_t magic;
    uint32_t version;
    uint32_t nextTemplateId;
    uint32_t nextBindingId;
    struct fl_co_user_key activeUserKey;
    uint32_t userKeyCount;
    uint32_t pad0;
    struct fl_co_user_key userKeys[FL_CO_MAX_USER_KEYS];
    struct fl_co_companion_record companions[FL_CO_MAX_COMPANIONS];
    struct fl_co_binding_record bindings[FL_CO_MAX_BINDINGS];
};

struct fl_co_identity {
    uint8_t hostPriv[32];
    uint8_t hostPub[65];
    uint8_t devicePriv[32];
    uint8_t devicePub[65];
};

struct fl_co_store {
    const struct fl_companion_provider *provider;
    struct fl_co_identity identity;
    struct fl_co_db *db;
};

int fl_co_store_open(struct fl_co_store *store,
                     const struct fl_companion_provider *provider);
void fl_co_store_close(struct fl_co_store *store);
int fl_co_store_save(struct fl_co_store *store, const struct fl_co_db *db);
struct fl_co_db *fl_co_db_clone(const struct fl_co_db *db);
void fl_co_db_free(struct fl_co_db *db);
int fl_co_db_validate(const struct fl_co_db *db);
int fl_co_db_cleanup_pending(struct fl_co_db *db);
int fl_co_db_build_user_key(const struct fl_co_device_key *device,
                            struct fl_co_user_key *key);
