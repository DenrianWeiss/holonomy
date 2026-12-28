// SPDX-License-Identifier: GPL-2.0-only
#include "companion_store.h"
#include "companion_crypto.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t fl_co_root_id[] = "fl-companion-root-v1";
static const uint8_t fl_co_db_id[] = "fl-companion-db-v1";

static int zero_bytes(const uint8_t *p, size_t n) {
    uint8_t any = 0;
    for (size_t i = 0; i < n; ++i)
        any |= p[i];
    return any == 0;
}

int fl_co_db_build_user_key(const struct fl_co_device_key *device,
                            struct fl_co_user_key *key) {
    if (!device || !key || device->id.len > FL_CO_DATA64_CAP)
        return -EINVAL;
    if (device->userId < 0 || device->subProfileId < 0)
        return -EINVAL;
    key->userId = device->userId;
    key->subProfileId = device->subProfileId;
    return 0;
}

static int valid_device_key(const struct fl_co_device_key *device) {
    return device && device->id.len <= FL_CO_DATA64_CAP &&
           device->userId >= 0 && device->subProfileId >= 0;
}

static int valid_companion_status(const struct fl_co_companion_status *s) {
    if (!s || !valid_device_key(&s->companionDeviceKey) || s->hostUserId < 0 ||
        s->isValid > 1)
        return 0;
    if (s->pad0[0] || s->pad0[1] || s->pad0[2] ||
        s->pad1[0] || s->pad1[1] || s->pad1[2] || s->pad1[3])
        return 0;
    if (s->enabledBusinessIds.len > FL_CO_ARRAY_CAP ||
        s->supportedBusinessIds.len > FL_CO_ARRAY_CAP ||
        s->deviceModelInfo.len > FL_CO_DATA1024_CAP ||
        s->deviceUserName.len > FL_CO_DATA256_CAP ||
        s->deviceName.len > FL_CO_DATA256_CAP ||
        s->deviceSubProfileName.len > FL_CO_DATA256_CAP)
        return 0;
    return 1;
}

int fl_co_db_validate(const struct fl_co_db *db) {
    if (!db || db->magic != FL_CO_DB_MAGIC || db->version != FL_CO_DB_VERSION ||
        !db->nextTemplateId || !db->nextBindingId ||
        db->userKeyCount > FL_CO_MAX_USER_KEYS)
        return -EINVAL;
    if (db->activeUserKey.userId < 0 || db->activeUserKey.subProfileId < 0)
        return -EINVAL;
    for (uint32_t i = 0; i < db->userKeyCount; ++i) {
        if (db->userKeys[i].userId < 0 || db->userKeys[i].subProfileId < 0)
            return -EINVAL;
    }
    for (uint32_t i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        const struct fl_co_binding_record *b = &db->bindings[i];
        if (b->present > 1 || b->pending > 1 || b->isTokenValid > 1)
            return -EINVAL;
        if (!b->present) {
            if (b->bindingId || b->refcount || b->token.state)
                return -EINVAL;
            continue;
        }
        if (!b->bindingId || !valid_device_key(&b->hostDeviceKey) ||
            b->companionUserKey.userId < 0 || b->companionUserKey.subProfileId < 0 ||
            b->hostIdentityPub[0] != 4 || b->companionIdentityPub[0] != 4)
            return -EINVAL;
        if (b->token.state > FL_CO_TOKEN_ACTIVE)
            return -EINVAL;
        if (b->token.state != FL_CO_TOKEN_NONE &&
            (!b->token.tokenId || !b->token.validity))
            return -EINVAL;
        if ((b->token.state == FL_CO_TOKEN_ACTIVE) != (b->isTokenValid != 0))
            return -EINVAL;
        for (uint32_t j = i + 1; j < FL_CO_MAX_BINDINGS; ++j) {
            if (db->bindings[j].present &&
                db->bindings[j].bindingId == b->bindingId)
                return -EINVAL;
        }
        uint32_t refs = 0;
        for (uint32_t j = 0; j < FL_CO_MAX_COMPANIONS; ++j) {
            const struct fl_co_companion_record *c = &db->companions[j];
            if (c->present && c->bindingId == b->bindingId)
                ++refs;
        }
        if (!b->pending && refs != b->refcount)
            return -EINVAL;
    }
    for (uint32_t i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        const struct fl_co_companion_record *c = &db->companions[i];
        if (c->present > 1 || c->pending > 1)
            return -EINVAL;
        if (!c->present) {
            if (c->status.templateId || c->bindingId)
                return -EINVAL;
            continue;
        }
        if (!c->status.templateId || !valid_companion_status(&c->status) ||
            !valid_device_key(&c->hostDeviceKey) ||
            c->hostSubProfileId < 0 || !c->bindingId ||
            c->hostIdentityPub[0] != 4 || c->companionIdentityPub[0] != 4)
            return -EINVAL;
        int found = 0;
        for (uint32_t j = 0; j < FL_CO_MAX_BINDINGS; ++j) {
            if (db->bindings[j].present &&
                db->bindings[j].bindingId == c->bindingId) {
                found = 1;
                break;
            }
        }
        if (!found)
            return -EINVAL;
        for (uint32_t j = i + 1; j < FL_CO_MAX_COMPANIONS; ++j) {
            if (db->companions[j].present &&
                db->companions[j].status.templateId == c->status.templateId &&
                !c->pending && !db->companions[j].pending)
                return -EINVAL;
        }
    }
    return 0;
}

int fl_co_db_cleanup_pending(struct fl_co_db *db) {
    if (!db)
        return -EINVAL;
    int changed = 0;
    for (uint32_t i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        if (db->companions[i].present && db->companions[i].pending) {
            fl_co_wipe(&db->companions[i], sizeof db->companions[i]);
            changed = 1;
        }
    }
    for (uint32_t i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *b = &db->bindings[i];
        if (!b->present)
            continue;
        if (b->pending) {
            fl_co_wipe(b, sizeof *b);
            changed = 1;
            continue;
        }
        if (b->token.state == FL_CO_TOKEN_PENDING) {
            fl_co_wipe(&b->token, sizeof b->token);
            b->isTokenValid = 0;
            changed = 1;
        }
        uint32_t refs = 0;
        for (uint32_t j = 0; j < FL_CO_MAX_COMPANIONS; ++j) {
            if (db->companions[j].present &&
                db->companions[j].bindingId == b->bindingId)
                ++refs;
        }
        if (refs != b->refcount) {
            b->refcount = refs;
            changed = 1;
        }
        if (!b->refcount) {
            fl_co_wipe(b, sizeof *b);
            changed = 1;
        }
    }
    return changed;
}

int fl_co_store_save(struct fl_co_store *store, const struct fl_co_db *db) {
    if (!store || !store->provider || !store->provider->replace || !db)
        return -EINVAL;
    return store->provider->replace(store->provider->context,
                                    fl_co_db_id, sizeof fl_co_db_id - 1,
                                    db, sizeof *db);
}

struct fl_co_db *fl_co_db_clone(const struct fl_co_db *db) {
    if (!db)
        return NULL;
    struct fl_co_db *copy = malloc(sizeof *copy);
    if (!copy)
        return NULL;
    memcpy(copy, db, sizeof *copy);
    return copy;
}

void fl_co_db_free(struct fl_co_db *db) {
    if (!db)
        return;
    fl_co_wipe(db, sizeof *db);
    free(db);
}

static int load_root(struct fl_co_store *store, uint8_t root[32]) {
    size_t size = 32;
    int rc = store->provider->load(store->provider->context,
                                   fl_co_root_id, sizeof fl_co_root_id - 1, root, &size);
    if (rc == -ENOENT) {
        if (fl_co_random(store->provider, root, 32))
            return -EIO;
        if (zero_bytes(root, 32)) {
            fl_co_wipe(root, 32);
            return -EIO;
        }
        rc = store->provider->create(store->provider->context,
                                     fl_co_root_id, sizeof fl_co_root_id - 1, root, 32);
        if (rc == -EEXIST) {
            fl_co_wipe(root, 32);
            size = 32;
            rc = store->provider->load(store->provider->context,
                                       fl_co_root_id, sizeof fl_co_root_id - 1, root, &size);
        }
        if (rc)
            return rc;
    } else if (rc) {
        return rc;
    }
    if (size != 32 || zero_bytes(root, 32))
        return -EINVAL;
    return 0;
}

static int derive_identity_key(const struct fl_co_store *store, const uint8_t root[32],
                               const char *label, uint8_t priv[32], uint8_t pub[65]) {
    (void)store;
    struct {
        char domain[16];
        char label[16];
        uint32_t counter;
    } info;
    memset(&info, 0, sizeof info);
    memcpy(info.domain, "fl-co-identity", 14);
    size_t label_len = strlen(label);
    if (label_len >= sizeof info.label)
        return -EINVAL;
    memcpy(info.label, label, label_len);
    for (uint32_t counter = 0; counter < 128; ++counter) {
        info.counter = counter;
        if (fl_co_hkdf_sha256(NULL, 0, root, 32, &info, sizeof info, priv, 32)) {
            fl_co_wipe(&info, sizeof info);
            return -EIO;
        }
        if (!fl_co_p256_public(priv, pub)) {
            fl_co_wipe(&info, sizeof info);
            return 0;
        }
    }
    fl_co_wipe(&info, sizeof info);
    fl_co_wipe(priv, 32);
    fl_co_wipe(pub, 65);
    return -EIO;
}

static int load_database(struct fl_co_store *store) {
    struct fl_co_db *db = malloc(sizeof *db);
    if (!db)
        return -ENOMEM;
    size_t size = sizeof *db;
    int rc = store->provider->load(store->provider->context,
                                   fl_co_db_id, sizeof fl_co_db_id - 1, db, &size);
    if (rc == -ENOENT) {
        memset(db, 0, sizeof *db);
        db->magic = FL_CO_DB_MAGIC;
        db->version = FL_CO_DB_VERSION;
        db->nextTemplateId = 1;
        db->nextBindingId = 1;
        rc = store->provider->create(store->provider->context,
                                     fl_co_db_id, sizeof fl_co_db_id - 1, db, sizeof *db);
        if (rc == -EEXIST) {
            size = sizeof *db;
            rc = store->provider->load(store->provider->context,
                                       fl_co_db_id, sizeof fl_co_db_id - 1, db, &size);
        }
        if (rc) {
            fl_co_db_free(db);
            return rc;
        }
    } else if (rc) {
        fl_co_db_free(db);
        return rc;
    }
    if (size != sizeof *db) {
        fl_co_db_free(db);
        return -EINVAL;
    }
    rc = fl_co_db_validate(db);
    if (rc) {
        fl_co_db_free(db);
        return rc;
    }
    if (fl_co_db_cleanup_pending(db)) {
        rc = fl_co_store_save(store, db);
        if (rc) {
            fl_co_db_free(db);
            return rc;
        }
    }
    rc = fl_co_db_validate(db);
    if (rc) {
        fl_co_db_free(db);
        return rc;
    }
    store->db = db;
    return 0;
}

int fl_co_store_open(struct fl_co_store *store,
                     const struct fl_companion_provider *provider) {
    if (!store || !provider || !provider->random || !provider->monotonic_seconds ||
        !provider->load || !provider->create || !provider->replace ||
        !provider->destroy)
        return -EINVAL;
    memset(store, 0, sizeof *store);
    store->provider = provider;
    uint8_t root[32];
    int rc = load_root(store, root);
    if (rc)
        return rc;
    rc = derive_identity_key(store, root, "host", store->identity.hostPriv,
                             store->identity.hostPub);
    if (!rc)
        rc = derive_identity_key(store, root, "device", store->identity.devicePriv,
                                 store->identity.devicePub);
    fl_co_wipe(root, sizeof root);
    if (rc) {
        fl_co_store_close(store);
        return rc;
    }
    rc = load_database(store);
    if (rc) {
        fl_co_store_close(store);
        return rc;
    }
    return 0;
}

void fl_co_store_close(struct fl_co_store *store) {
    if (!store)
        return;
    fl_co_db_free(store->db);
    store->db = NULL;
    fl_co_wipe(&store->identity, sizeof store->identity);
    store->provider = NULL;
}
