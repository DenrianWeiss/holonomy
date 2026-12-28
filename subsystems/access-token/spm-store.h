// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "spm.h"
#include "permissions.h"
#include <stdlib.h>

// One registry per boot, serialized by the hub gate. Store only actual
// payload lengths, not maximum-size buffers per process or per policy.
struct spm_record {
    struct spm_record *next;
    struct spm_fields f;
    unsigned char data[];
};
struct spm_refs {
    struct spm_refs *next;
    unsigned key;
    uint64_t counts[SPM_SPAWNERS];
};
enum { SPM_BUCKETS = 512, SPM_STORE_LIMIT = 64 * 1024 * 1024 };
struct spm_store {
    struct spm_record *rows[SPM_BUCKETS];
    struct spm_refs *refs[2][SPM_BUCKETS];
    size_t bytes;
};
static inline unsigned spm_bucket(unsigned key) {
    return (key * UINT32_C(2654435761)) >> 23;
}
static inline struct spm_record **spm_slot(struct spm_store *s, unsigned token) {
    struct spm_record **slot = &s->rows[spm_bucket(token)];
    while (*slot && (*slot)->f.token != token)
        slot = &(*slot)->next;
    return slot;
}
static inline int spm_payload_valid(const struct spm_call *c) {
    int n = spm_layout(&c->f);
    if (n < 0 || c->f.name_size < 2 || c->data[c->f.name_size - 1] ||
        memchr(c->data, 0, c->f.name_size - 1))
        return -EINVAL;
    // Extended records are byte packed, including the final NUL in size.
    size_t i = c->f.extra_offset;
    while (i < (size_t)n) {
        uint32_t len;
        if (n - i < 8)
            return -EINVAL;
        memcpy(&len, c->data + i + 4, sizeof len);
        i += 8;
        if (!len || len > n - i || c->data[i + len - 1])
            return -EINVAL;
        i += len;
    }
    return n;
}
static inline int spm_entries(struct spm_store *s, unsigned role, struct spm_call *c) {
    int read = c->cmd == FL_SPM_GET;
    if (role != SPM_INIT && role != SPM_SERVICE && !(read && role > SPM_SPAWN_BASE))
        return -EACCES;
    if (!c->key)
        return -EINVAL;
    // Native and shell entries belong to PID 1. The token service owns
    // only application entries. SPM cannot mint a new self token.
    if (!read && (role == SPM_INIT ? !fl_is_boot_token(c->key) : ((c->key >> 27) & 3u) != 0))
        return -EPERM;
    struct spm_record **slot = spm_slot(s, c->key), *old = *slot;
    if (c->cmd == FL_SPM_ADD && old) {
        // PID 1 runs load_access_token_id twice on cold boot. Like the
        // native bitmap, accept only an identical boot publication. Compare
        // all canonical v1 fields and every payload byte, never the transient
        // guest content pointer. HAP conflicts retain the OH EEXIST contract.
        if (role == SPM_INIT && !memcmp(&old->f, &c->f, sizeof old->f) &&
            !memcmp(old->data, c->data, (size_t)spm_layout(&old->f)))
            return 0;
        return -EEXIST;
    }
    if (c->cmd != FL_SPM_ADD && !old)
        return -ENODATA;
    size_t old_size = old ? sizeof *old + (size_t)spm_layout(&old->f) : 0;
    if (read) {
        c->f = old->f;
        memcpy(c->data, old->data, old_size - sizeof *old);
        return 0;
    }
    if (c->cmd == FL_SPM_REMOVE) {
        *slot = old->next;
        s->bytes -= old_size;
        free(old);
        return 0;
    }
    int n = spm_payload_valid(c);
    if (n < 0 || c->f.token != c->key)
        return -EINVAL;
    size_t size = sizeof *old + (size_t)n;
    if (s->bytes - old_size > SPM_STORE_LIMIT - size)
        return -EDQUOT;
    struct spm_record *r = malloc(size);
    if (!r)
        return -ENOMEM;
    r->f = c->f;
    if (old)
        r->f.uid = old->f.uid;
    memcpy(r->data, c->data, n);
    r->next = old ? old->next : NULL;
    *slot = r;
    s->bytes = s->bytes - old_size + size;
    free(old);
    return 0;
}
static inline uint64_t spm_count(const struct spm_refs *r) {
    uint64_t total = 0;
    if (r)
        for (unsigned i = 0; i < SPM_SPAWNERS; ++i)
            total += r->counts[i];
    return total;
}
static inline void spm_drop_refs(struct spm_store *s, struct spm_refs **slot) {
    struct spm_refs *r = *slot;
    *slot = r->next;
    s->bytes -= sizeof *r;
    free(r);
}
static inline int spm_apply(struct spm_store *s, unsigned role, struct spm_call *c) {
    if (!spm_command(c->cmd))
        return -ENOTTY;
    if (c->cmd == FL_SPM_VERSION) {
        c->key = SPM_VERSION;
        return 0;
    }
    if (c->cmd == FL_SPM_ADD || c->cmd == FL_SPM_SET || c->cmd == FL_SPM_GET || c->cmd == FL_SPM_REMOVE)
        return spm_entries(s, role, c);
    int read = c->cmd == FL_SPM_UID_GET || c->cmd == FL_SPM_TOKEN_GET;
    int token = c->cmd == FL_SPM_TOKEN_GET || c->cmd == FL_SPM_TOKEN_SET;
    if (!role || (!read && (!c->spawn || c->spawn > SPM_SPAWNERS ||
                             role != SPM_SPAWN_BASE + c->spawn)))
        return -EACCES;
    if (c->cmd == FL_SPM_CLEAR) {
        // Restarting a spawner must not clear counts belonging to other
        // spawners, including other instances serving the very same uid.
        for (unsigned t = 0; t < 2; ++t) {
            for (unsigned i = 0; i < SPM_BUCKETS; ++i) {
                struct spm_refs **slot = &s->refs[t][i];
                while (*slot) {
                    (*slot)->counts[c->spawn - 1] = 0;
                    if (!spm_count(*slot))
                        spm_drop_refs(s, slot);
                    else
                        slot = &(*slot)->next;
                }
            }
        }
        return 0;
    }
    if (token && !c->key)
        return -EINVAL;
    struct spm_refs **slot = &s->refs[token][spm_bucket(c->key)];
    while (*slot && (*slot)->key != c->key)
        slot = &(*slot)->next;
    struct spm_refs *r = *slot;
    if (read) {
        c->count = spm_count(r);
        return 0;
    }
    if (c->op != 1 && c->op != 2)
        return -EINVAL;
    unsigned i = c->spawn - 1;
    if (c->op == 2) {
        if (!r || !r->counts[i])
            return -ENODATA;
        --r->counts[i];
        if (!spm_count(r))
            spm_drop_refs(s, slot);
        return 0;
    }
    if (token && !*spm_slot(s, c->key))
        return -ENODATA;
    if (!r) {
        if (s->bytes > SPM_STORE_LIMIT - sizeof *r)
            return -EDQUOT;
        r = calloc(1, sizeof *r);
        if (!r)
            return -ENOMEM;
        r->key = c->key;
        *slot = r;
        s->bytes += sizeof *r;
    }
    if (spm_count(r) == UINT64_MAX)
        return -EOVERFLOW;
    ++r->counts[i];
    return 0;
}
