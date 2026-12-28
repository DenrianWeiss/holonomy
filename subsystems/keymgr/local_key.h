// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "device.h"

// Owned and serialized by the supervisor, one instance per user per boot.
// The runner cannot supply service handles, user IDs or callbacks. Zero-init
// before first use. Callbacks return zero or a negative errno except unlocked.
struct fl_local_signer {
    void *handle;
    int (*validate)(void *, const unsigned char *, size_t);
    int (*sign)(void *, const unsigned char *, size_t, unsigned char *, size_t *);
    void (*destroy)(void *);
};
struct fl_local_authority {
    void *context;
    // Check the authenticated user and current boot. Only 1 confirms AFU.
    int (*unlocked)(void *, uint32_t);
    // Apply the native provider's own policy and keyring checks with readback.
    int (*change)(void *, uint32_t, const unsigned char *, size_t, int remove);
};
struct fl_local_key {
    struct fl_local_signer signer;
    struct fl_local_authority authority;
    uint32_t user;
    unsigned char der[4096];
    size_t length;
    int afu, active, stopping;
};

// Ownership transfers only on success. Preparation never changes trust.
static inline int fl_local_prepare(struct fl_local_key *key, uint32_t user,
                                   struct fl_local_signer *signer,
                                   const struct fl_local_authority *authority,
                                   const unsigned char *der, size_t length) {
    if (!key || !signer || !signer->handle || !signer->validate || !signer->sign ||
        !signer->destroy || !authority || !authority->change || !der || !length)
        return -EINVAL;
    if (key->length)
        return -EBUSY;
    if (length > sizeof key->der)
        return -EMSGSIZE;
    memcpy(key->der, der, length);
    int rc = signer->validate(signer->handle, key->der, length);
    if (rc) {
        memset(key->der, 0, length);
        return rc;
    }
    key->signer = *signer;
    *signer = (struct fl_local_signer){0};
    key->authority = *authority;
    key->user = user;
    key->length = length;
    key->afu = key->active = key->stopping = 0;
    return 0;
}

// AFU is latched across screen re-locks until reset, not inferred from
// cert_toggle_info_s.status, time, boot completion or account existence.
static inline int fl_local_refresh(struct fl_local_key *key, uint32_t user) {
    if (!key || !key->length)
        return -ENOENT;
    if (key->stopping || user != key->user)
        return -EACCES;
    if (!key->afu) {
        if (!key->authority.unlocked)
            return -EOPNOTSUPP;
        int state = key->authority.unlocked(key->authority.context, user);
        if (state != 1)
            return state < 0 ? state : state == 0 ? -EACCES : -EIO;
        key->afu = 1;
    }
    return 0;
}

static inline int fl_local_toggle(struct fl_local_key *key, uint32_t user,
                                  unsigned cmd, const struct fl_cert_meta *meta) {
    if (cmd != FL_CERT_ACTIVATE && cmd != FL_CERT_DEACTIVATE)
        return -ENOTTY;
    if (!meta || meta->chain || meta->local != 1 || meta->afu != 1)
        return -EINVAL;
    if (!key || !key->length)
        return -ENOENT;
    if (key->stopping || user != key->user || meta->length != key->length ||
        memcmp(meta->body.der, key->der, key->length))
        return -EACCES;
    int remove = cmd == FL_CERT_DEACTIVATE;
    if (remove && !key->active)
        return -ENOENT;
    if (!remove) {
        if (key->active)
            return -EEXIST;
        int rc = fl_local_refresh(key, user);
        if (!rc)
            rc = key->signer.validate(key->signer.handle, key->der, key->length);
        if (rc)
            return rc;
    }
    int rc = key->authority.change(key->authority.context, user, key->der, key->length, remove);
    if (!rc)
        key->active = !remove;
    return rc;
}

// Called only after the service has authorized the requesting client.
static inline int fl_local_sign(struct fl_local_key *key, uint32_t user,
                                const unsigned char *data, size_t length,
                                unsigned char *sig, size_t *size) {
    if (!key || !key->length || !key->active || !key->afu || user != key->user)
        return -EACCES;
    if (!data || !length || !size)
        return -EINVAL;
    int rc = key->signer.validate(key->signer.handle, key->der, key->length);
    return rc ? rc : key->signer.sign(key->signer.handle, data, length, sig, size);
}

// Do not lose the handle needed to retry an unsuccessful unlink. No signing
// is permitted during or after a failed teardown.
static inline int fl_local_reset(struct fl_local_key *key) {
    if (!key)
        return -EINVAL;
    if (!key->length)
        return 0;
    key->stopping = 1;
    key->afu = 0;
    if (key->active) {
        int rc = key->authority.change(key->authority.context, key->user, key->der, key->length, 1);
        if (rc)
            return rc;
    }
    key->signer.destroy(key->signer.handle);
    memset(key, 0, sizeof *key);
    return 0;
}
