// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "fbex.h"
#include <errno.h>
#include <stdlib.h>

// Huawei linux-6.6 security/keys/keyctl.c and user_defined.c. This is the
// private, volatile subset for storage_daemon's fscrypt v1 logon keys. Never
// look up an external serial, run a callout or export a logon payload.
struct fl_fbex_payload {
    uint32_t mode;
    uint8_t raw[64];
    uint32_t size;
};
_Static_assert(sizeof(struct fl_fbex_payload) == 72, "fscrypt_key");
struct fl_fbex_alias {
    struct fl_fbex_alias *next;
    int32_t id;
    char name[256];
};
struct fl_fbex_secret {
    struct fl_fbex_secret *next;
    struct fl_fbex_alias *aliases;
    struct fl_fbex_sim *issuer;
    struct fl_fbex_key_id issue;
    bool bound;
    uint8_t descriptor[8];
    uint8_t raw[64];
};
struct fl_fbex_session {
    struct fl_fbex_secret *secrets;
    unsigned count, links;
    int32_t serial, session, fscrypt;
    bool restricted;
    int (*claim)(struct fl_fbex_secret *, const char *);
    int (*release)(struct fl_fbex_secret *);
    int release_error;
};
#define FL_FBEX_SESSION_ID (-3)

static inline int32_t fl_fbex_next(struct fl_fbex_session *s) {
    if (s->serial == INT32_MAX)
        return -122; // Linux EDQUOT
    return ++s->serial;
}

static inline void fl_fbex_forget(struct fl_fbex_session *s, struct fl_fbex_secret **p) {
    struct fl_fbex_secret *key = *p;
    if (key->bound && s->release) {
        int rc = s->release(key);
        if (rc && !s->release_error)
            s->release_error = rc;
    }
    *p = key->next;
    while (key->aliases) {
        struct fl_fbex_alias *a = key->aliases;
        key->aliases = a->next;
        free(a);
        --s->links;
    }
    // Final unlink or session destruction evicts the RAM cache and plaintext.
    // A later unlocked GenerateAppkey reloads the persistent key from store.
    struct fl_fbex_sim *issuer = key->issuer;
    for (size_t i = 0; i < issuer->count; ++i) {
        struct fl_fbex_issue *issued = &issuer->issued[i];
        if (issued->double_id == key->issue.double_id && issued->single_id == key->issue.single_id &&
            issued->status == key->issue.status) {
            *issued = issuer->issued[--issuer->count];
            issuer->issued[issuer->count] = (struct fl_fbex_issue){0};
            break;
        }
    }
    volatile uint8_t *v = key->raw;
    for (size_t i = 0; i < sizeof key->raw; ++i)
        v[i] = 0;
    free(key);
    --s->count;
}

static inline void fl_fbex_lock_keys(struct fl_fbex_session *s, uint32_t user, bool all) {
    struct fl_fbex_secret **p = &s->secrets;
    while (*p) {
        if (all || (*p)->issue.single_id == user)
            fl_fbex_forget(s, p);
        else
            p = &(*p)->next;
    }
}

// Called only after a successful local ADD_APPKEY2. A process may have
// several outstanding requests, and closes the device before add_key().
static inline int fl_fbex_stage(struct fl_fbex_session *s, struct fl_fbex_sim *issuer,
                                const struct fl_fbex_req *req) {
    struct fl_fbex_secret **p = &s->secrets;
    while (*p) {
        struct fl_fbex_secret *k = *p;
        if (k->issuer == issuer && k->issue.double_id == req->double_id &&
            k->issue.single_id == req->single_id && k->issue.status == req->status &&
            !memcmp(k->raw, req->buf, sizeof k->raw)) {
            // Move to head so fbex.inc's LIFO rollback on copy_to_user fault
            // targets this reservation; keep s->count bounded on retries.
            *p = k->next;
            k->next = s->secrets;
            s->secrets = k;
            return 0;
        }
        p = &(*p)->next;
    }
    if (s->count >= 4096)
        return -122;
    struct fl_fbex_secret *key = calloc(1, sizeof *key);
    if (!key)
        return -12;
    key->issuer = issuer;
    key->issue = (struct fl_fbex_key_id){req->double_id, req->single_id, req->status};
    memcpy(key->raw, req->buf, sizeof key->raw);
    key->next = s->secrets;
    s->secrets = key;
    ++s->count;
    return 0;
}

static inline bool fl_fbex_root(const struct fl_fbex_session *s, int32_t id) {
    return id == FL_FBEX_SESSION_ID || (id > 0 && id == s->session);
}

static inline long fl_fbex_find(const struct fl_fbex_session *s, int32_t ring,
                                const char *type, const char *name) {
    if (fl_fbex_root(s, ring) && !strcmp(type, "keyring") && !strcmp(name, "fscrypt"))
        return s->fscrypt ? s->fscrypt : -126;
    if (!s->fscrypt || (!fl_fbex_root(s, ring) && ring != s->fscrypt) ||
        strcmp(type, "logon"))
        return -126; // Linux ENOKEY
    for (struct fl_fbex_secret *key = s->secrets; key; key = key->next)
        for (struct fl_fbex_alias *a = key->aliases; a; a = a->next)
            if (!strcmp(a->name, name))
                return a->id;
    return -126;
}

static inline long fl_fbex_link(struct fl_fbex_session *s, int32_t ring, const char *name,
                                const struct fl_fbex_payload *payload) {
    if (!s->fscrypt || ring != s->fscrypt)
        return -126;
    if (s->restricted)
        return -EPERM;
    const char *colon = strchr(name, ':');
    if (!colon || colon == name || strlen(name) >= sizeof(((struct fl_fbex_alias *)0)->name) ||
        payload->mode || payload->size != sizeof payload->raw)
        return -EINVAL;
    // Match the caller's staging buffer against a newly issued test key.
    // Never treat foreign key material as a valid session object.
    struct fl_fbex_secret *match = NULL;
    for (struct fl_fbex_secret *key = s->secrets; key; key = key->next) {
        unsigned diff = 0;
        for (size_t i = 0; i < sizeof key->raw; ++i)
            diff |= key->raw[i] ^ payload->raw[i];
        if (!diff)
            match = key;
    }
    if (!match)
        return -129; // Linux EKEYREJECTED
    for (struct fl_fbex_secret *key = s->secrets; key; key = key->next)
        for (struct fl_fbex_alias *a = key->aliases; a; a = a->next)
            if (!strcmp(a->name, name))
                return match == key ? a->id : -EACCES;
    if (s->links >= 4096 * 3)
        return -122;
    struct fl_fbex_alias *alias = malloc(sizeof *alias);
    if (!alias)
        return -ENOMEM;
    int32_t id = fl_fbex_next(s);
    if (id < 0) {
        free(alias);
        return id;
    }
    if (s->claim) {
        int rc = s->claim(match, name);
        if (rc) {
            free(alias);
            return rc;
        }
    }
    strcpy(alias->name, name);
    alias->id = id;
    alias->next = match->aliases;
    match->aliases = alias;
    ++s->links;
    return id;
}

static inline long fl_fbex_unlink(struct fl_fbex_session *s, int32_t id, int32_t ring) {
    if (fl_fbex_root(s, ring) && id > 0 && s->fscrypt == id) {
        fl_fbex_lock_keys(s, 0, true);
        s->fscrypt = 0;
        s->restricted = false;
        return 0;
    }
    if (!s->fscrypt || ring != s->fscrypt)
        return -126;
    for (struct fl_fbex_secret **p = &s->secrets; *p; p = &(*p)->next) {
        for (struct fl_fbex_alias **a = &(*p)->aliases; *a; a = &(*a)->next) {
            if ((*a)->id != id)
                continue;
            struct fl_fbex_alias *gone = *a;
            *a = gone->next;
            free(gone);
            --s->links;
            if (!(*p)->aliases)
                fl_fbex_forget(s, p);
            return 0;
        }
    }
    return -126;
}
