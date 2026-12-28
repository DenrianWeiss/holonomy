// SPDX-License-Identifier: GPL-2.0-only
#include "account_auth.h"
#include "account_sha256.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define N (FL_ACCOUNT_AUTH_MAX_ID + 1)
struct role_disk {
    uint32_t magic, version;
    uint32_t roles[N];
    uint8_t present[(N + 7) / 8];
};
struct __attribute__((packed)) token_wire {
    uint8_t magic[4];
    uint32_t version, flags, privilege, pid, grant_time;
    int32_t validity;
    uint8_t challenge[32];
    uint8_t auth_token[1024];
    uint64_t auth_token_size;
    int32_t user_cipher;
    uint8_t nonce[12];
    uint8_t tag[32];
};
static const uint8_t root_id[] = "fl-account-root-v1";
static const uint8_t roles_id[] = "fl-account-roles-v1";
static const char *const privileges[] = {
    "ohos.privilege.manage_local_accounts",
    "ohos.privilege.kill_process",
    "ohos.privilege.modify_system_time",
    "ohos.privilege.modify_security_settings",
    "ohos.privilege.reset_device",
    "ohos.privilege.set_secure_shield_mode",
    "ohos.privilege.erase_device",
    "ohos.privilege.manage_domain_account_server_configs",
    "ohos.privilege.format_data_disk",
    "ohos.privilege.manage_enterprise_device_management_applications",
    "ohos.privilege.monitor_raw_usb_packets",
    "ohos.privilege.operate_raw_net_packets",
    "ohos.privilege.set_device_security_level",
    "ohos.privilege.manage_global_scope_certificate",
};
void fl_account_auth_wipe(void *ptr, size_t size) {
    volatile uint8_t *p = ptr;
    while (size--)
        *p++ = 0;
}
static int present(const struct fl_account_auth *a, uint32_t id) {
    return id < N && (a->present[id / 8] & (1u << (id % 8)));
}
static void mark(uint8_t *bits, uint32_t id, int value) {
    if (value)
        bits[id / 8] |= 1u << (id % 8);
    else
        bits[id / 8] &= ~(1u << (id % 8));
}
static int valid_role(uint32_t role) {
    return role == FL_ACCOUNT_ROLE_ADMIN || role == FL_ACCOUNT_ROLE_NORMAL ||
           role == FL_ACCOUNT_ROLE_GUEST || role == FL_ACCOUNT_ROLE_PRIVATE;
}
static int save_roles(struct fl_account_auth *a, const uint32_t *roles, const uint8_t *bits) {
    struct role_disk disk = {.magic = 0x52554c46, .version = 1};
    memcpy(disk.roles, roles, sizeof disk.roles);
    memcpy(disk.present, bits, sizeof disk.present);
    int rc = a->store(a->context, roles_id, sizeof roles_id - 1, &disk, sizeof disk, 1);
    fl_account_auth_wipe(&disk, sizeof disk);
    return rc;
}
static int load_roles(struct fl_account_auth *a) {
    struct role_disk disk;
    size_t size = sizeof disk;
    int rc = a->load(a->context, roles_id, sizeof roles_id - 1, &disk, &size);
    if (rc == -ENOENT)
        return 0;
    if (rc)
        return rc;
    rc = -EINVAL;
    if (size != sizeof disk || disk.magic != 0x52554c46 || disk.version != 1)
        goto out;
    for (uint32_t id = 0; id < N; ++id) {
        int has = disk.present[id / 8] & (1u << (id % 8));
        if ((has && (!id || !valid_role(disk.roles[id]))) || (!has && disk.roles[id]))
            goto out;
    }
    memcpy(a->roles, disk.roles, sizeof a->roles);
    memcpy(a->present, disk.present, sizeof a->present);
    a->initialized = 1;
    rc = 0;
out:
    fl_account_auth_wipe(&disk, sizeof disk);
    return rc;
}
int fl_account_auth_init(struct fl_account_auth *a) {
    if (!a || !a->random || !a->now || !a->load || !a->store || !a->remove)
        return -EINVAL;
    memset(a->roles, 0, sizeof a->roles);
    memset(a->present, 0, sizeof a->present);
    memset(a->root, 0, sizeof a->root);
    a->initialized = a->root_ready = 0;
    size_t size = sizeof a->root;
    int rc = a->load(a->context, root_id, sizeof root_id - 1, a->root, &size);
    if (rc == -ENOENT) {
        if (a->random(a->context, a->root, sizeof a->root))
            return -EIO;
        rc = a->store(a->context, root_id, sizeof root_id - 1, a->root, sizeof a->root, 0);
        if (rc == -EEXIST) {
            fl_account_auth_wipe(a->root, sizeof a->root);
            size = sizeof a->root;
            rc = a->load(a->context, root_id, sizeof root_id - 1, a->root, &size);
            if (!rc && size != sizeof a->root)
                rc = -EINVAL;
        }
        if (rc)
            return rc;
    } else if (rc || size != sizeof a->root) {
        return rc ? rc : -EINVAL;
    }
    rc = load_roles(a);
    if (rc) {
        fl_account_auth_wipe(a->root, sizeof a->root);
        return rc;
    }
    a->root_ready = 1;
    return 0;
}
int fl_account_auth_migrate(struct fl_account_auth *a, const uint8_t *ids,
                            const uint8_t *roles, size_t bytes) {
    if (!a || !a->root_ready || !ids || !roles || !bytes || bytes % 4 ||
        bytes / 4 > FL_ACCOUNT_AUTH_MAX_ID)
        return -EINVAL;
    uint32_t *staged_roles = calloc(N, sizeof *staged_roles);
    uint8_t *staged_present = calloc(1, (N + 7) / 8);
    if (!staged_roles || !staged_present) {
        free(staged_roles);
        free(staged_present);
        return -ENOMEM;
    }
    int rc = -EINVAL;
    for (size_t off = 0; off < bytes; off += 4) {
        uint32_t id, role;
        memcpy(&id, ids + off, 4);
        memcpy(&role, roles + off, 4);
        if (!id || id > FL_ACCOUNT_AUTH_MAX_ID || !valid_role(role) ||
            (staged_present[id / 8] & (1u << (id % 8))))
            goto out;
        staged_roles[id] = role;
        mark(staged_present, id, 1);
    }
    if (a->initialized) {
        rc = !memcmp(a->roles, staged_roles, sizeof a->roles) &&
             !memcmp(a->present, staged_present, sizeof a->present) ? 0 : -EEXIST;
        goto out;
    }
    rc = save_roles(a, staged_roles, staged_present);
    if (!rc) {
        memcpy(a->roles, staged_roles, sizeof a->roles);
        memcpy(a->present, staged_present, sizeof a->present);
        a->initialized = 1;
    }
out:
    fl_account_auth_wipe(staged_roles, N * sizeof *staged_roles);
    fl_account_auth_wipe(staged_present, (N + 7) / 8);
    free(staged_roles);
    free(staged_present);
    return rc;
}
int fl_account_auth_get(const struct fl_account_auth *a, uint32_t id, uint32_t *role) {
    if (!a || !role)
        return -EINVAL;
    if (!id || id > FL_ACCOUNT_AUTH_MAX_ID)
        return -ENOENT;
    if (!a->root_ready)
        return -ENODATA;
    // AccountMgr can query before its asynchronous migration. A successfully
    // loaded empty store has no users, and must remain eligible for migration.
    if (!present(a, id))
        return -ENOENT;
    *role = a->roles[id];
    return 0;
}
static int privilege_code(const uint8_t *permission, size_t size, uint32_t *code, uint32_t *flags) {
    if (size > FL_ACCOUNT_PERMISSION_MAX || (size && memchr(permission, 0, size)))
        return -EINVAL;
    if (!size) {
        *code = 0;
        *flags = 0;
        return 0;
    }
    for (uint32_t i = 0; i < sizeof privileges / sizeof *privileges; ++i) {
        if (strlen(privileges[i]) == size && !memcmp(privileges[i], permission, size)) {
            *code = i;
            *flags = 1;
            return 0;
        }
    }
    return -EINVAL;
}
static uint32_t mask_user(const uint8_t root[32], const uint8_t nonce[12]) {
    struct {
        uint8_t domain[19];
        uint8_t nonce[12];
    } input = {.domain = "fl-account-mask-v1"};
    _Static_assert(sizeof input.domain == sizeof "fl-account-mask-v1", "mask domain");
    memcpy(input.nonce, nonce, 12);
    uint8_t mask[32];
    fl_account_hmac_sha256(root, &input, sizeof input, mask);
    uint32_t value;
    memcpy(&value, mask, 4);
    fl_account_auth_wipe(&input, sizeof input);
    fl_account_auth_wipe(mask, sizeof mask);
    return value;
}
static void seal_token(struct fl_account_auth *a, struct token_wire *token, uint32_t user) {
    token->user_cipher = (int32_t)(user ^ mask_user(a->root, token->nonce));
    fl_account_hmac_sha256(a->root, token, offsetof(struct token_wire, tag), token->tag);
}
static int open_token(struct fl_account_auth *a, const void *bytes, size_t size,
                      struct token_wire *token) {
    static const uint8_t magic[4] = {'F','L','A','T'};
    if (!bytes || size != sizeof *token)
        return FL_ACCOUNT_TOKEN_INVALID;
    memcpy(token, bytes, sizeof *token);
    if (memcmp(token->magic, magic, 4) || token->version != 1 || token->flags > 1 ||
        token->validity <= 0 || token->auth_token_size > sizeof token->auth_token ||
        (token->flags && token->privilege >= sizeof privileges / sizeof *privileges))
        return FL_ACCOUNT_TOKEN_INVALID;
    uint8_t expected[32];
    fl_account_hmac_sha256(a->root, token, offsetof(struct token_wire, tag), expected);
    uint8_t different = 0;
    for (unsigned i = 0; i < 32; ++i)
        different |= expected[i] ^ token->tag[i];
    fl_account_auth_wipe(expected, sizeof expected);
    return different ? FL_ACCOUNT_TOKEN_INVALID : 0;
}
static int verify_decoded(struct fl_account_auth *a, const struct token_wire *token,
                          const struct fl_account_verify_param *param,
                          struct fl_account_verify_result *result) {
    uint32_t code, flags;
    int rc = privilege_code(param->permission, param->permission_size, &code, &flags);
    if (rc)
        return rc;
    if (token->flags != flags || (flags && token->privilege != code))
        return FL_ACCOUNT_TOKEN_INVALID;
    uint32_t user = (uint32_t)token->user_cipher ^ mask_user(a->root, token->nonce);
    if (!user || user > FL_ACCOUNT_AUTH_MAX_ID || !present(a, user))
        return FL_ACCOUNT_TOKEN_INVALID;
    if (!flags && a->roles[user] != FL_ACCOUNT_ROLE_ADMIN)
        return FL_ACCOUNT_TOKEN_INVALID;
    uint64_t now = a->now(a->context);
    if (now > UINT32_MAX || now < token->grant_time)
        return FL_ACCOUNT_TOKEN_INVALID;
    uint32_t elapsed = (uint32_t)now - token->grant_time;
    if (elapsed > (uint32_t)token->validity)
        return FL_ACCOUNT_TOKEN_EXPIRED;
    memset(result, 0, sizeof *result);
    result->pid = token->pid;
    result->privilege = token->privilege;
    result->grant_time = token->grant_time;
    result->validity = token->validity;
    memcpy(result->challenge, token->challenge, sizeof result->challenge);
    memcpy(result->auth_token, token->auth_token, sizeof result->auth_token);
    result->auth_token_size = token->auth_token_size;
    result->user = (int32_t)user;
    result->remaining = token->validity - (int32_t)elapsed;
    return 0;
}
int fl_account_auth_verify(struct fl_account_auth *a, const void *bytes, size_t size,
                           const struct fl_account_verify_param *param,
                           struct fl_account_verify_result *result) {
    if (!a || !a->root_ready || !param || !result || param->permission_size > FL_ACCOUNT_PERMISSION_MAX)
        return -EINVAL;
    struct token_wire token;
    int rc = open_token(a, bytes, size, &token);
    if (!rc)
        rc = verify_decoded(a, &token, param, result);
    fl_account_auth_wipe(&token, sizeof token);
    return rc;
}
int fl_account_auth_apply(struct fl_account_auth *a, const struct fl_account_apply *param,
                          struct fl_account_apply_result *result) {
    if (!a || !a->root_ready || !param || !result || !param->user ||
        (uint32_t)param->user > FL_ACCOUNT_AUTH_MAX_ID || param->validity <= 0 ||
        param->permission_size > FL_ACCOUNT_PERMISSION_MAX ||
        param->auth_token_size > sizeof param->auth_token)
        return -EINVAL;
    if (!present(a, param->user) || a->roles[param->user] != FL_ACCOUNT_ROLE_ADMIN)
        return -EACCES;
    if (param->auth_token_size &&
        (!a->validate_auth || a->validate_auth(a->context, param->user, param->auth_token,
                                              param->auth_token_size)))
        return -EACCES;
    struct token_wire token = {.version = 1, .pid = param->pid, .validity = param->validity,
                               .auth_token_size = param->auth_token_size};
    memcpy(token.magic, "FLAT", 4);
    uint32_t code, flags;
    int rc = privilege_code(param->permission, param->permission_size, &code, &flags);
    token.privilege = code;
    token.flags = flags;
    if (rc)
        return rc;
    uint64_t now = a->now(a->context);
    if (now > UINT32_MAX)
        return -ERANGE;
    token.grant_time = now;
    memcpy(token.challenge, param->challenge, sizeof token.challenge);
    memcpy(token.auth_token, param->auth_token, sizeof token.auth_token);
    if (a->random(a->context, token.nonce, sizeof token.nonce))
        return -EIO;
    seal_token(a, &token, param->user);
    memset(result, 0, sizeof *result);
    memcpy(result->token, &token, sizeof token);
    result->token_size = sizeof token;
    result->remaining = param->validity;
    result->grant_time = token.grant_time;
    fl_account_auth_wipe(&token, sizeof token);
    return 0;
}
static int role_token(struct fl_account_auth *a, uint32_t id, const void *bytes, size_t size) {
    struct fl_account_verify_param param = {0};
    struct fl_account_verify_result result;
    int rc = fl_account_auth_verify(a, bytes, size, &param, &result);
    if (!rc) {
        int own = result.user == (int32_t)id;
        fl_account_auth_wipe(&result, sizeof result);
        return own ? 0 : -EACCES;
    }
    static const char permission[] = "ohos.privilege.manage_local_accounts";
    memcpy(param.permission, permission, sizeof permission - 1);
    param.permission_size = sizeof permission - 1;
    rc = fl_account_auth_verify(a, bytes, size, &param, &result);
    fl_account_auth_wipe(&result, sizeof result);
    return rc;
}
int fl_account_auth_set(struct fl_account_auth *a, uint32_t id, uint32_t role,
                        uint32_t token_type, const void *first, size_t first_size,
                        const void *second, size_t second_size) {
    if (!a || !a->root_ready || !id || id > FL_ACCOUNT_AUTH_MAX_ID || !valid_role(role) ||
        (first_size && !first) || (second_size && !second))
        return -EINVAL;
    int rc = 0;
    if (token_type == 0) {
        if (!first_size || second_size)
            return -EINVAL;
        rc = role_token(a, id, first, first_size);
    } else if (token_type == 1) {
        if (!a->validate_enterprise)
            return -EACCES;
        rc = a->validate_enterprise(a->context, id, role, first, first_size, second, second_size);
    } else if (token_type == 2) {
        if (role != FL_ACCOUNT_ROLE_PRIVATE || first_size || second_size)
            return -EACCES;
    } else {
        return -EINVAL;
    }
    if (rc)
        return rc;
    uint32_t old = a->roles[id];
    int had = present(a, id);
    a->roles[id] = role;
    mark(a->present, id, 1);
    rc = save_roles(a, a->roles, a->present);
    if (rc) {
        a->roles[id] = old;
        mark(a->present, id, had);
    } else {
        a->initialized = 1;
    }
    return rc;
}
int fl_account_auth_delete(struct fl_account_auth *a, uint32_t id,
                           const void *token, size_t token_size) {
    if (!a || !a->root_ready || !id || id > FL_ACCOUNT_AUTH_MAX_ID || (token_size && !token))
        return -EINVAL;
    if (!present(a, id))
        return -ENOENT;
    if (a->roles[id] == FL_ACCOUNT_ROLE_ADMIN) {
        if (!token_size)
            return -EACCES;
        int rc = role_token(a, id, token, token_size);
        if (rc)
            return rc;
    }
    uint32_t old = a->roles[id];
    a->roles[id] = 0;
    mark(a->present, id, 0);
    int rc = save_roles(a, a->roles, a->present);
    if (rc) {
        a->roles[id] = old;
        mark(a->present, id, 1);
    }
    return rc;
}
void fl_account_auth_close(struct fl_account_auth *a) {
    if (!a)
        return;
    void *context = a->context;
    fl_account_auth_wipe(a, sizeof *a);
    a->context = context;
}
