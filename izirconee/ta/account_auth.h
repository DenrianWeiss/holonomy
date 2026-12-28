// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

#define FL_ACCOUNT_AUTH_MAX_ID 10736u
#define FL_ACCOUNT_PERMISSION_MAX 1024u
#define FL_ACCOUNT_AUTH_TOKEN_MAX 1024u
#define FL_ACCOUNT_USER_TOKEN_MAX 2048u
#define FL_ACCOUNT_CHALLENGE_SIZE 32u

enum {
    FL_ACCOUNT_ROLE_ADMIN = 0,
    FL_ACCOUNT_ROLE_NORMAL = 1,
    FL_ACCOUNT_ROLE_GUEST = 2,
    FL_ACCOUNT_ROLE_PRIVATE = 1024,
    FL_ACCOUNT_TOKEN_INVALID = 0x10000004,
    FL_ACCOUNT_TOKEN_EXPIRED = 0x10000005,
};
struct __attribute__((packed)) fl_account_apply {
    uint32_t pid;
    uint8_t permission[FL_ACCOUNT_PERMISSION_MAX + 1];
    uint64_t permission_size;
    int32_t validity;
    int32_t user;
    uint8_t auth_token[FL_ACCOUNT_AUTH_TOKEN_MAX];
    uint64_t auth_token_size;
    uint8_t challenge[FL_ACCOUNT_CHALLENGE_SIZE];
};
struct __attribute__((packed)) fl_account_apply_result {
    uint8_t token[FL_ACCOUNT_USER_TOKEN_MAX];
    uint64_t token_size;
    int32_t remaining;
    uint32_t grant_time;
};
struct __attribute__((packed)) fl_account_verify_param {
    uint8_t permission[FL_ACCOUNT_PERMISSION_MAX + 1];
    uint64_t permission_size;
};
struct __attribute__((packed)) fl_account_verify_result {
    uint32_t pid;
    uint32_t privilege;
    uint32_t grant_time;
    int32_t validity;
    uint8_t challenge[FL_ACCOUNT_CHALLENGE_SIZE];
    uint8_t auth_token[FL_ACCOUNT_AUTH_TOKEN_MAX];
    uint64_t auth_token_size;
    int32_t user;
    int32_t remaining;
};
_Static_assert(sizeof(struct fl_account_apply) == 2109 &&
               sizeof(struct fl_account_apply_result) == 2064 &&
               sizeof(struct fl_account_verify_param) == 1033 &&
               sizeof(struct fl_account_verify_result) == 1088, "AccountMgr packed ABI");

struct fl_account_auth {
    void *context;
    uint32_t roles[FL_ACCOUNT_AUTH_MAX_ID + 1];
    uint8_t present[(FL_ACCOUNT_AUTH_MAX_ID + 8) / 8];
    uint8_t root[32];
    int initialized, root_ready;
    int (*random)(void *, void *, size_t);
    uint64_t (*now)(void *);
    int (*load)(void *, const void *, size_t, void *, size_t *);
    int (*store)(void *, const void *, size_t, const void *, size_t, int);
    int (*remove)(void *, const void *, size_t);
    int (*validate_auth)(void *, uint32_t, const void *, size_t);
    int (*validate_enterprise)(void *, uint32_t, uint32_t,
                               const void *, size_t, const void *, size_t);
};
void fl_account_auth_wipe(void *, size_t);
int fl_account_auth_init(struct fl_account_auth *auth);
int fl_account_auth_migrate(struct fl_account_auth *auth, const uint8_t *ids,
                            const uint8_t *roles, size_t bytes);
int fl_account_auth_get(const struct fl_account_auth *auth, uint32_t id, uint32_t *role);
int fl_account_auth_apply(struct fl_account_auth *auth, const struct fl_account_apply *param,
                          struct fl_account_apply_result *result);
int fl_account_auth_verify(struct fl_account_auth *auth, const void *token, size_t token_size,
                           const struct fl_account_verify_param *param,
                           struct fl_account_verify_result *result);
int fl_account_auth_set(struct fl_account_auth *auth, uint32_t id, uint32_t role,
                        uint32_t token_type, const void *first, size_t first_size,
                        const void *second, size_t second_size);
int fl_account_auth_delete(struct fl_account_auth *auth, uint32_t id,
                           const void *token, size_t token_size);
void fl_account_auth_close(struct fl_account_auth *auth);
