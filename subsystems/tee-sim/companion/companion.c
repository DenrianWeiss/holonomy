// SPDX-License-Identifier: GPL-2.0-only
#include "companion.h"
#include "companion_abi.h"
#include "companion_crypto.h"
#include "companion_store.h"
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define FL_CO_HOST_SESSIONS 16u
#define FL_CO_COMP_SESSIONS 16u
#define FL_CO_PROTO_V1 1u
#define FL_CO_ALG_V1 1u
#define FL_CO_CHECK_TTL 120u
#define FL_CO_TOKEN_VALIDITY 300u
#define FL_CO_CLOCK_WINDOW 600u

#define ENV_HDR 28u
#define ENV_TAG 16u
#define ENV_SIG_MAX 72u
#define FL_CO_MAX_STACK_PLAIN FL_CO_DATA20000_CAP

enum {
    ENV_ADD_REQ = 1,
    ENV_ADD_RESP = 2,
    ENV_ADD_END = 3,
    ENV_CHECK_REQ = 10,
    ENV_CHECK_RESP = 11,
    ENV_TOKEN_PRE_REQ = 20,
    ENV_TOKEN_PRE_RESP = 21,
    ENV_TOKEN_ISSUE_REQ = 22,
    ENV_TOKEN_ISSUED_RESP = 23,
    ENV_TOKEN_AUTH_REQ = 30,
    ENV_TOKEN_AUTH_RESP = 31,
};

enum host_phase {
    HP_FREE = 0,
    HP_OFFER,
    HP_ADD_REQ,
    HP_CHECK,
    HP_TOKEN_PRE,
    HP_TOKEN_BEGUN,
    HP_TOKEN_AUTH,
};

enum comp_phase {
    CP_FREE = 0,
    CP_OFFER,
    CP_BINDING,
    CP_TOKEN_PRE,
    CP_TOKEN_ISSUED,
};

struct host_session {
    uint8_t used;
    uint8_t phase;
    int32_t request_id;
    uint32_t session_id;
    uint8_t eph_priv[32];
    uint8_t eph_pub[65];
    uint8_t nonce[32];
    uint8_t comp_eph_pub[65];
    uint8_t key_h2c[32];
    uint8_t key_c2h[32];
    uint8_t prk[32];
    uint32_t tx_seq;
    uint32_t rx_seq;
    uint8_t offer_hash[32];
    struct fl_co_device_key host_dev;
    struct fl_co_device_key comp_dev;
    uint8_t comp_identity_pub[65];
    uint64_t schedule_id;
    uint32_t binding_id;
    uint64_t template_id;
    uint64_t token_id;
    uint64_t issued_at;
    uint32_t validity;
    uint8_t challenge[32];
    uint64_t check_challenge;
    uint8_t check_salt[32];
    int32_t check_user_id;
    uint64_t created_at;
};

struct comp_session {
    uint8_t used;
    uint8_t phase;
    int32_t request_id;
    uint32_t session_id;
    uint8_t key_h2c[32];
    uint8_t key_c2h[32];
    uint8_t prk[32];
    uint32_t tx_seq;
    uint32_t rx_seq;
    struct fl_co_device_key host_dev;
    struct fl_co_device_key comp_dev;
    uint8_t host_identity_pub[65];
    uint8_t comp_identity_pub[65];
    uint16_t protocols[FL_CO_ARRAY_CAP];
    uint32_t protocol_count;
    uint16_t capabilities[FL_CO_ARRAY_CAP];
    uint32_t capability_count;
    uint32_t binding_id;
    uint64_t template_id;
    uint64_t token_id;
    uint64_t issued_at;
    uint32_t validity;
    uint8_t link_key[32];
    uint8_t challenge[32];
};

struct fl_companion {
    struct fl_companion_provider provider;
    struct fl_co_store store;
    atomic_flag lock;
    struct host_session host[FL_CO_HOST_SESSIONS];
    struct comp_session comp[FL_CO_COMP_SESSIONS];
    int ready;
};

static inline uint16_t rd16(const uint8_t *p) {
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}
static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static inline void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32));
}

static void lock(struct fl_companion *c) {
    while (atomic_flag_test_and_set_explicit(&c->lock, memory_order_acquire))
        ;
}
static void unlock(struct fl_companion *c) {
    atomic_flag_clear_explicit(&c->lock, memory_order_release);
}

static TEEC_Result map_error(int rc) {
    if (rc > 0)
        return (TEEC_Result)rc;
    switch (rc) {
    case 0: return TEEC_SUCCESS;
    case -EINVAL:
    case -ERANGE: return TEEC_ERROR_BAD_PARAMETERS;
    case -EACCES:
    case -EPERM: return TEEC_ERROR_ACCESS_DENIED;
    case -ENOENT:
    case -ENODATA: return TEEC_ERROR_ITEM_NOT_FOUND;
    case -EEXIST: return TEEC_ERROR_ACCESS_CONFLICT;
    case -EBADMSG: return TEEC_ERROR_MAC_INVALID;
    case -ETIMEDOUT: return TEEC_ERROR_BAD_STATE;
    case -EBUSY: return TEEC_ERROR_BUSY;
    case -ENOMEM: return TEEC_ERROR_OUT_OF_MEMORY;
    case -ENOSPC: return TEEC_ERROR_EXCESS_DATA;
    case -ENOSYS: return TEEC_ERROR_NOT_SUPPORTED;
    case -EIO:
    default: return TEEC_ERROR_GENERIC;
    }
}

static int validate_pad(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (p[i])
            return -EINVAL;
    return 0;
}

static int validate_u16_array(const struct fl_co_u16_array64 *a) {
    return a->len <= FL_CO_ARRAY_CAP ? 0 : -EINVAL;
}

static int validate_i32_array(const struct fl_co_i32_array64 *a) {
    return a->len <= FL_CO_ARRAY_CAP ? 0 : -EINVAL;
}

static int validate_device_key(const struct fl_co_device_key *key) {
    if (!key || key->id.len > FL_CO_DATA64_CAP ||
        key->userId < 0 || key->subProfileId < 0)
        return -EINVAL;
    return 0;
}

static int validate_status(const struct fl_co_companion_status *s) {
    if (!s)
        return -EINVAL;
    if (s->hostUserId < 0 || s->isValid > 1 ||
        validate_pad(s->pad0, sizeof s->pad0) ||
        validate_pad(s->pad1, sizeof s->pad1))
        return -EINVAL;
    if (validate_device_key(&s->companionDeviceKey) ||
        validate_i32_array(&s->enabledBusinessIds) ||
        validate_i32_array(&s->supportedBusinessIds) ||
        s->deviceModelInfo.len > FL_CO_DATA1024_CAP ||
        s->deviceUserName.len > FL_CO_DATA256_CAP ||
        s->deviceName.len > FL_CO_DATA256_CAP ||
        s->deviceSubProfileName.len > FL_CO_DATA256_CAP)
        return -EINVAL;
    return 0;
}

static int validate_binding_status(const struct fl_co_binding_status *b) {
    if (!b || b->bindingId <= 0 || b->isTokenValid > 1 ||
        validate_pad(b->pad, sizeof b->pad) ||
        b->companionUserKey.userId < 0 ||
        b->companionUserKey.subProfileId < 0 ||
        validate_device_key(&b->hostDeviceKey))
        return -EINVAL;
    return 0;
}

static int validate_sec_message(const void *data, uint32_t len, uint32_t cap) {
    return (data && len <= cap) ? 0 : -EINVAL;
}

static struct host_session *find_free_host(struct fl_companion *c) {
    for (unsigned i = 0; i < FL_CO_HOST_SESSIONS; ++i)
        if (!c->host[i].used)
            return &c->host[i];
    return NULL;
}

static struct host_session *find_host_req(struct fl_companion *c, int32_t request_id) {
    for (unsigned i = 0; i < FL_CO_HOST_SESSIONS; ++i)
        if (c->host[i].used && c->host[i].request_id == request_id)
            return &c->host[i];
    return NULL;
}

static struct comp_session *find_free_comp(struct fl_companion *c) {
    for (unsigned i = 0; i < FL_CO_COMP_SESSIONS; ++i)
        if (!c->comp[i].used)
            return &c->comp[i];
    return NULL;
}

static struct comp_session *find_comp_req(struct fl_companion *c, int32_t request_id) {
    for (unsigned i = 0; i < FL_CO_COMP_SESSIONS; ++i)
        if (c->comp[i].used && c->comp[i].request_id == request_id)
            return &c->comp[i];
    return NULL;
}

static void clear_host(struct host_session *s) {
    fl_co_wipe(s, sizeof *s);
}

static void clear_comp(struct comp_session *s) {
    fl_co_wipe(s, sizeof *s);
}

static int host_session_id_used(struct fl_companion *c, uint32_t session_id) {
    for (unsigned i = 0; i < FL_CO_HOST_SESSIONS; ++i)
        if (c->host[i].used && c->host[i].session_id == session_id)
            return 1;
    for (unsigned i = 0; i < FL_CO_COMP_SESSIONS; ++i)
        if (c->comp[i].used && c->comp[i].session_id == session_id)
            return 1;
    return 0;
}

static int random_u32(struct fl_companion *c, uint32_t *out, int nonzero) {
    uint32_t v;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        if (fl_co_random(&c->provider, &v, sizeof v))
            return -EIO;
        if ((!nonzero || v) && !host_session_id_used(c, v)) {
            *out = v;
            return 0;
        }
    }
    return -EIO;
}

static int random_u64_nonzero(struct fl_companion *c, uint64_t *out) {
    uint64_t v;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        if (fl_co_random(&c->provider, &v, sizeof v))
            return -EIO;
        if (v) {
            *out = v;
            return 0;
        }
    }
    return -EIO;
}

static int commit_db(struct fl_companion *c, struct fl_co_db *tmp) {
    if (!tmp)
        return -ENOMEM;
    int rc = fl_co_store_save(&c->store, tmp);
    if (rc) {
        fl_co_db_free(tmp);
        return rc;
    }
    struct fl_co_db *old = c->store.db;
    c->store.db = tmp;
    fl_co_db_free(old);
    return 0;
}

static struct fl_co_companion_record *find_companion(struct fl_co_db *db,
                                                      uint64_t template_id,
                                                      int include_pending) {
    for (unsigned i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        struct fl_co_companion_record *r = &db->companions[i];
        if (r->present && r->status.templateId == template_id &&
            (include_pending || !r->pending))
            return r;
    }
    return NULL;
}

static struct fl_co_binding_record *find_binding(struct fl_co_db *db,
                                                  uint32_t binding_id,
                                                  int include_pending) {
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *r = &db->bindings[i];
        if (r->present && r->bindingId == binding_id &&
            (include_pending || !r->pending))
            return r;
    }
    return NULL;
}

static uint32_t alloc_template_id(struct fl_co_db *db) {
    uint32_t candidate = db->nextTemplateId ? db->nextTemplateId : 1;
    for (unsigned attempt = 0; attempt < FL_CO_MAX_COMPANIONS + 2; ++attempt) {
        if (!find_companion(db, candidate, 1)) {
            db->nextTemplateId = candidate + 1 ? candidate + 1 : 1;
            return candidate;
        }
        ++candidate;
        if (!candidate)
            candidate = 1;
    }
    return 0;
}

static uint32_t alloc_binding_id(struct fl_co_db *db) {
    uint32_t candidate = db->nextBindingId ? db->nextBindingId : 1;
    for (unsigned attempt = 0; attempt < FL_CO_MAX_BINDINGS + 4; ++attempt) {
        if (!find_binding(db, candidate, 1)) {
            db->nextBindingId = candidate + 1 ? candidate + 1 : 1;
            return candidate;
        }
        ++candidate;
        if (!candidate)
            candidate = 1;
    }
    return 0;
}

static void recompute_refcounts(struct fl_co_db *db) {
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *b = &db->bindings[i];
        if (!b->present)
            continue;
        uint32_t refs = 0;
        for (unsigned j = 0; j < FL_CO_MAX_COMPANIONS; ++j) {
            struct fl_co_companion_record *c = &db->companions[j];
            if (c->present && c->bindingId == b->bindingId)
                ++refs;
        }
        b->refcount = refs;
    }
}

static int call_trust(struct fl_companion *c, int role,
                      const struct fl_co_device_key *device,
                      const uint8_t public_key[65]) {
    if (!c->provider.trust_peer)
        return -EACCES;
    if (c->provider.trust_peer(c->provider.context, role, device, public_key))
        return -EACCES;
    return 0;
}

static int call_authorize(struct fl_companion *c, uint32_t operation,
                          const struct fl_co_device_key *host_dev,
                          const struct fl_co_device_key *comp_dev,
                          uint64_t template_id, uint32_t binding_id,
                          uint64_t token_id, uint64_t schedule_id,
                          uint64_t now, struct fl_companion_auth_decision *decision) {
    if (!c->provider.authorize || !decision)
        return -EACCES;
    struct fl_companion_auth_request request;
    memset(&request, 0, sizeof request);
    request.operation = operation;
    if (host_dev)
        request.hostDevice = *host_dev;
    if (comp_dev)
        request.companionDevice = *comp_dev;
    request.templateId = template_id;
    request.bindingId = binding_id;
    request.tokenId = token_id;
    request.scheduleId = schedule_id;
    request.now = now;
    memset(decision, 0, sizeof *decision);
    if (c->provider.authorize(c->provider.context, &request, decision))
        return -EACCES;
    return 0;
}

static uint64_t provider_now(struct fl_companion *c) {
    return c->provider.monotonic_seconds(c->provider.context);
}

static void hash_lists(const struct fl_co_u16_array64 *protocols,
                       const struct fl_co_u16_array64 *capabilities,
                       uint8_t out[32]) {
    uint8_t buffer[300];
    static const char domain[] = "FL-CO-LISTS";
    size_t off = 0;
    memcpy(buffer + off, domain, sizeof domain - 1);
    off += sizeof domain - 1;
    wr32(buffer + off, protocols->len); off += 4;
    wr32(buffer + off, capabilities->len); off += 4;
    for (uint32_t i = 0; i < protocols->len; ++i) {
        wr16(buffer + off, protocols->data[i]);
        off += 2;
    }
    for (uint32_t i = 0; i < capabilities->len; ++i) {
        wr16(buffer + off, capabilities->data[i]);
        off += 2;
    }
    fl_co_sha256(buffer, off, out);
}

static int derive_session_keys(const uint8_t shared[32],
                               const uint8_t nonce_host[32],
                               const uint8_t nonce_comp[32],
                               uint32_t session_id,
                               const uint8_t host_eph_pub[65],
                               const uint8_t comp_eph_pub[65],
                               uint8_t prk[32], uint8_t key_h2c[32],
                               uint8_t key_c2h[32]) {
    uint8_t salt[64];
    uint8_t info[160];
    memcpy(salt, nonce_host, 32);
    memcpy(salt + 32, nonce_comp, 32);
    static const char prk_domain[] = "FL-CO-PRK";
    size_t off = 0;
    memcpy(info + off, prk_domain, sizeof prk_domain - 1);
    off += sizeof prk_domain - 1;
    wr32(info + off, session_id); off += 4;
    memcpy(info + off, host_eph_pub, 65); off += 65;
    memcpy(info + off, comp_eph_pub, 65); off += 65;
    if (fl_co_hkdf_sha256(salt, sizeof salt, shared, 32, info, off, prk, 32))
        return -EIO;
    static const char key_domain[] = "FL-CO-KEYS";
    uint8_t key_info[32];
    memcpy(key_info, key_domain, sizeof key_domain - 1);
    size_t key_off = sizeof key_domain - 1;
    wr32(key_info + key_off, session_id); key_off += 4;
    uint8_t keys[64];
    if (fl_co_hkdf_expand(prk, key_info, key_off, keys, sizeof keys))
        return -EIO;
    memcpy(key_h2c, keys, 32);
    memcpy(key_c2h, keys + 32, 32);
    fl_co_wipe(keys, sizeof keys);
    fl_co_wipe(salt, sizeof salt);
    fl_co_wipe(info, sizeof info);
    return 0;
}

static int derive_link_key(const uint8_t prk[32], uint32_t session_id,
                           uint32_t binding_id, uint8_t link_key[32]) {
    static const char domain[] = "FL-CO-LINK";
    uint8_t info[32];
    memcpy(info, domain, sizeof domain - 1);
    size_t off = sizeof domain - 1;
    wr32(info + off, session_id); off += 4;
    wr32(info + off, binding_id); off += 4;
    return fl_co_hkdf_expand(prk, info, off, link_key, 32) ? -EIO : 0;
}

// Signed handshake offer (1006 -> 2002): fixed 251 bytes.
#define OFFER_SIGNED 178u
#define OFFER_SIZE 251u
static int build_offer(const uint8_t identity_priv[32], uint32_t session_id,
                       uint16_t proto, uint16_t algorithm,
                       const uint8_t eph_pub[65], const uint8_t nonce[32],
                       const uint8_t identity_pub[65],
                       uint8_t out[OFFER_SIZE]) {
    memset(out, 0, OFFER_SIZE);
    memcpy(out, "FLCO", 4);
    out[4] = 1;
    out[5] = 1;
    wr16(out + 6, OFFER_SIZE);
    wr32(out + 8, session_id);
    wr16(out + 12, proto);
    wr16(out + 14, algorithm);
    memcpy(out + 16, eph_pub, 65);
    memcpy(out + 81, nonce, 32);
    memcpy(out + 113, identity_pub, 65);
    uint8_t signature[ENV_SIG_MAX];
    size_t sig_len = 0;
    if (fl_co_p256_sign(identity_priv, out, OFFER_SIGNED, signature, &sig_len))
        return -EIO;
    out[178] = (uint8_t)sig_len;
    memcpy(out + 179, signature, sig_len);
    fl_co_wipe(signature, sizeof signature);
    return 0;
}

struct offer_view {
    uint32_t session_id;
    uint16_t proto;
    uint16_t algorithm;
    uint8_t eph_pub[65];
    uint8_t nonce[32];
    uint8_t identity_pub[65];
    uint8_t hash[32];
};

static int parse_offer(const uint8_t *msg, size_t len, struct offer_view *view) {
    if (!msg || len != OFFER_SIZE || memcmp(msg, "FLCO", 4) ||
        msg[4] != 1 || msg[5] != 1 || rd16(msg + 6) != OFFER_SIZE)
        return -EBADMSG;
    unsigned sig_len = msg[178];
    if (sig_len < 8 || sig_len > ENV_SIG_MAX)
        return -EBADMSG;
    memset(view, 0, sizeof *view);
    view->session_id = rd32(msg + 8);
    view->proto = rd16(msg + 12);
    view->algorithm = rd16(msg + 14);
    if (!view->session_id || view->proto != FL_CO_PROTO_V1 ||
        view->algorithm != FL_CO_ALG_V1)
        return -ENOSYS;
    memcpy(view->eph_pub, msg + 16, 65);
    memcpy(view->nonce, msg + 81, 32);
    memcpy(view->identity_pub, msg + 113, 65);
    if (view->eph_pub[0] != 4 || view->identity_pub[0] != 4)
        return -EBADMSG;
    if (fl_co_p256_verify(view->identity_pub, msg, OFFER_SIGNED,
                          msg + 179, sig_len))
        return -EBADMSG;
    fl_co_sha256(msg, len, view->hash);
    return 0;
}

// Signed handshake response (2002 -> 1007): fixed 443 bytes.
#define RESP_SIGNED 370u
#define RESP_SIZE 443u
static int build_response(const uint8_t identity_priv[32], uint32_t session_id,
                          uint16_t proto, uint16_t algorithm,
                          const uint8_t eph_pub[65], const uint8_t nonce[32],
                          const uint8_t identity_pub[65],
                          const struct fl_co_device_key *host_dev,
                          const struct fl_co_device_key *comp_dev,
                          const uint8_t offer_hash[32],
                          uint8_t out[RESP_SIZE]) {
    memset(out, 0, RESP_SIZE);
    memcpy(out, "FLCR", 4);
    out[4] = 1;
    out[5] = 2;
    wr16(out + 6, RESP_SIZE);
    wr32(out + 8, session_id);
    wr16(out + 12, proto);
    wr16(out + 14, algorithm);
    memcpy(out + 16, eph_pub, 65);
    memcpy(out + 81, nonce, 32);
    memcpy(out + 113, identity_pub, 65);
    memcpy(out + 178, host_dev, sizeof *host_dev);
    memcpy(out + 258, comp_dev, sizeof *comp_dev);
    memcpy(out + 338, offer_hash, 32);
    uint8_t signature[ENV_SIG_MAX];
    size_t sig_len = 0;
    if (fl_co_p256_sign(identity_priv, out, RESP_SIGNED, signature, &sig_len))
        return -EIO;
    out[370] = (uint8_t)sig_len;
    memcpy(out + 371, signature, sig_len);
    fl_co_wipe(signature, sizeof signature);
    return 0;
}

struct response_view {
    uint32_t session_id;
    uint16_t proto;
    uint16_t algorithm;
    uint8_t eph_pub[65];
    uint8_t nonce[32];
    uint8_t identity_pub[65];
    struct fl_co_device_key host_dev;
    struct fl_co_device_key comp_dev;
    uint8_t offer_hash[32];
};

static int parse_response(const uint8_t *msg, size_t len, struct response_view *view) {
    if (!msg || len != RESP_SIZE || memcmp(msg, "FLCR", 4) ||
        msg[4] != 1 || msg[5] != 2 || rd16(msg + 6) != RESP_SIZE)
        return -EBADMSG;
    unsigned sig_len = msg[370];
    if (sig_len < 8 || sig_len > ENV_SIG_MAX)
        return -EBADMSG;
    memset(view, 0, sizeof *view);
    view->session_id = rd32(msg + 8);
    view->proto = rd16(msg + 12);
    view->algorithm = rd16(msg + 14);
    if (!view->session_id || view->proto != FL_CO_PROTO_V1 ||
        view->algorithm != FL_CO_ALG_V1)
        return -ENOSYS;
    memcpy(view->eph_pub, msg + 16, 65);
    memcpy(view->nonce, msg + 81, 32);
    memcpy(view->identity_pub, msg + 113, 65);
    memcpy(&view->host_dev, msg + 178, sizeof view->host_dev);
    memcpy(&view->comp_dev, msg + 258, sizeof view->comp_dev);
    memcpy(view->offer_hash, msg + 338, 32);
    if (view->eph_pub[0] != 4 || view->identity_pub[0] != 4)
        return -EBADMSG;
    if (fl_co_p256_verify(view->identity_pub, msg, RESP_SIGNED,
                          msg + 371, sig_len))
        return -EBADMSG;
    return 0;
}

static void envelope_nonce(const uint8_t extra[8], uint32_t seq,
                           uint8_t nonce[12]) {
    memcpy(nonce, extra, 8);
    wr32(nonce + 8, seq);
}

static void envelope_head(uint8_t header[ENV_HDR], uint8_t type, uint8_t dir,
                          uint32_t session_id, uint32_t seq, uint32_t ct_len) {
    memcpy(header, "FLE1", 4);
    header[4] = 1;
    header[5] = type;
    header[6] = 0;
    header[7] = dir;
    wr32(header + 8, session_id);
    wr32(header + 12, seq);
    wr32(header + 16, ct_len);
    memset(header + 20, 0, 8);
}

static void envelope_digest(const uint8_t *header, const uint8_t *cipher,
                            size_t ct_len, const uint8_t tag[16],
                            uint8_t digest[32]) {
    static const char domain[] = "FL-CO-ENV";
    const void *parts[4] = {domain, header, cipher, tag};
    const size_t lengths[4] = {sizeof domain - 1, ENV_HDR, ct_len, ENV_TAG};
    fl_co_sha256_parts(parts, lengths, 4, digest);
}

static int envelope_build(struct fl_companion *c, uint8_t type, uint8_t dir,
                          uint32_t session_id, uint32_t seq,
                          const uint8_t key[32], const uint8_t sign_priv[32],
                          const uint8_t *plain, size_t plain_len,
                          uint8_t *out, size_t capacity, size_t *out_len) {
    if (!plain || !out || !out_len || plain_len > FL_CO_DATA20000_CAP)
        return -EINVAL;
    size_t needed = ENV_HDR + plain_len + ENV_TAG + 1 + ENV_SIG_MAX;
    if (capacity < needed)
        return -ENOSPC;
    uint8_t header[ENV_HDR];
    envelope_head(header, type, dir, session_id, seq, (uint32_t)plain_len);
    if (fl_co_random(&c->provider, header + 20, 8))
        return -EIO;
    uint8_t nonce[12];
    envelope_nonce(header + 20, seq, nonce);
    if (fl_co_gcm_encrypt(key, nonce, header, sizeof header,
                          plain, plain_len, out + ENV_HDR,
                          out + ENV_HDR + plain_len))
        return -EIO;
    uint8_t digest[32];
    envelope_digest(header, out + ENV_HDR, plain_len,
                    out + ENV_HDR + plain_len, digest);
    uint8_t signature[ENV_SIG_MAX];
    size_t sig_len = 0;
    if (fl_co_p256_sign_digest(sign_priv, digest, signature, &sig_len)) {
        fl_co_wipe(digest, sizeof digest);
        fl_co_wipe(signature, sizeof signature);
        return -EIO;
    }
    fl_co_wipe(digest, sizeof digest);
    memcpy(out, header, ENV_HDR);
    size_t off = ENV_HDR + plain_len + ENV_TAG;
    out[off++] = (uint8_t)sig_len;
    memcpy(out + off, signature, sig_len);
    off += sig_len;
    fl_co_wipe(nonce, sizeof nonce);
    fl_co_wipe(signature, sizeof signature);
    *out_len = off;
    return 0;
}

static int envelope_open(const uint8_t *msg, size_t msg_len,
                         uint8_t expect_type, uint8_t expect_dir,
                         uint32_t expect_session, uint32_t expect_seq,
                         const uint8_t key[32], const uint8_t peer_pub[65],
                         uint8_t *plain_out, size_t plain_cap, size_t *plain_len) {
    if (!msg || !plain_out || !plain_len ||
        msg_len < ENV_HDR + ENV_TAG + 1 ||
        memcmp(msg, "FLE1", 4) || msg[4] != 1 || msg[5] != expect_type ||
        msg[6] != 0 || msg[7] != expect_dir)
        return -EBADMSG;
    uint32_t session_id = rd32(msg + 8);
    uint32_t seq = rd32(msg + 12);
    uint32_t ct_len = rd32(msg + 16);
    if (session_id != expect_session || seq != expect_seq)
        return -EBADMSG;
    if (ct_len > plain_cap || ct_len > FL_CO_DATA20000_CAP)
        return -EBADMSG;
    size_t tag_off = ENV_HDR + ct_len;
    size_t sig_len_off = tag_off + ENV_TAG;
    if (msg_len < sig_len_off + 1)
        return -EBADMSG;
    unsigned sig_len = msg[sig_len_off];
    if (sig_len < 8 || sig_len > ENV_SIG_MAX ||
        msg_len != sig_len_off + 1 + sig_len)
        return -EBADMSG;
    const uint8_t *tag = msg + tag_off;
    const uint8_t *sig = msg + sig_len_off + 1;
    uint8_t digest[32];
    envelope_digest(msg, msg + ENV_HDR, ct_len, tag, digest);
    if (fl_co_p256_verify_digest(peer_pub, digest, sig, sig_len)) {
        fl_co_wipe(digest, sizeof digest);
        return -EBADMSG;
    }
    fl_co_wipe(digest, sizeof digest);
    uint8_t nonce[12];
    envelope_nonce(msg + 20, seq, nonce);
    if (fl_co_gcm_decrypt(key, nonce, msg, ENV_HDR,
                          msg + ENV_HDR, ct_len, tag, plain_out))
        return -EBADMSG;
    fl_co_wipe(nonce, sizeof nonce);
    *plain_len = ct_len;
    return 0;
}

// Payload serializers.
static size_t build_add_req(uint64_t schedule_id,
                            const struct fl_co_device_key *host_dev,
                            const struct fl_co_device_key *comp_dev,
                            const struct fl_co_data1024 *fwk,
                            uint8_t *out, size_t cap) {
    if (fwk->len > FL_CO_DATA1024_CAP || cap < 8 + 80 + 80 + 2 + fwk->len)
        return 0;
    size_t off = 0;
    wr64(out + off, schedule_id); off += 8;
    memcpy(out + off, host_dev, 80); off += 80;
    memcpy(out + off, comp_dev, 80); off += 80;
    wr16(out + off, (uint16_t)fwk->len); off += 2;
    memcpy(out + off, fwk->data, fwk->len); off += fwk->len;
    return off;
}

static size_t build_check_resp(uint32_t binding_id, uint64_t challenge,
                               const uint8_t salt[32], const uint8_t list_hash[32],
                               uint64_t timestamp, uint8_t *out, size_t cap) {
    if (cap < 4 + 8 + 32 + 32 + 8)
        return 0;
    size_t off = 0;
    wr32(out + off, binding_id); off += 4;
    wr64(out + off, challenge); off += 8;
    memcpy(out + off, salt, 32); off += 32;
    memcpy(out + off, list_hash, 32); off += 32;
    wr64(out + off, timestamp); off += 8;
    return off;
}

static size_t build_token_pre_req(uint64_t token_id, uint64_t template_id,
                                  uint32_t binding_id, uint64_t issued_at,
                                  uint32_t validity, const struct fl_co_data1024 *fwk,
                                  uint8_t *out, size_t cap) {
    if (cap < 34 + fwk->len)
        return 0;
    size_t off = 0;
    wr64(out + off, token_id); off += 8;
    wr64(out + off, template_id); off += 8;
    wr32(out + off, binding_id); off += 4;
    wr64(out + off, issued_at); off += 8;
    wr32(out + off, validity); off += 4;
    wr16(out + off, (uint16_t)fwk->len); off += 2;
    memcpy(out + off, fwk->data, fwk->len); off += fwk->len;
    return off;
}

static size_t build_token_pre_resp(uint64_t token_id, uint64_t template_id,
                                   uint32_t binding_id, const uint8_t nonce[32],
                                   uint8_t *out, size_t cap) {
    if (cap < 52)
        return 0;
    size_t off = 0;
    wr64(out + off, token_id); off += 8;
    wr64(out + off, template_id); off += 8;
    wr32(out + off, binding_id); off += 4;
    memcpy(out + off, nonce, 32); off += 32;
    return off;
}

static size_t build_token_issue_req(uint64_t token_id, uint64_t template_id,
                                    uint32_t binding_id, uint64_t issued_at,
                                    uint32_t validity, uint8_t *out, size_t cap) {
    if (cap < 32)
        return 0;
    size_t off = 0;
    wr64(out + off, token_id); off += 8;
    wr64(out + off, template_id); off += 8;
    wr32(out + off, binding_id); off += 4;
    wr64(out + off, issued_at); off += 8;
    wr32(out + off, validity); off += 4;
    return off;
}

static size_t build_token_issued_resp(uint64_t token_id, uint64_t template_id,
                                      uint32_t binding_id, uint64_t issued_at,
                                      uint32_t validity, int32_t atl, int32_t esl,
                                      uint8_t *out, size_t cap) {
    if (cap < 40)
        return 0;
    size_t off = 0;
    wr64(out + off, token_id); off += 8;
    wr64(out + off, template_id); off += 8;
    wr32(out + off, binding_id); off += 4;
    wr64(out + off, issued_at); off += 8;
    wr32(out + off, validity); off += 4;
    wr32(out + off, (uint32_t)atl); off += 4;
    wr32(out + off, (uint32_t)esl); off += 4;
    return off;
}

static size_t build_token_auth_req(uint64_t token_id, uint64_t template_id,
                                   uint32_t binding_id, uint64_t schedule_id,
                                   const uint8_t challenge[32], uint64_t timestamp,
                                   const struct fl_co_data1024 *fwk,
                                   uint8_t *out, size_t cap) {
    if (cap < 70 + fwk->len)
        return 0;
    size_t off = 0;
    wr64(out + off, token_id); off += 8;
    wr64(out + off, template_id); off += 8;
    wr32(out + off, binding_id); off += 4;
    wr64(out + off, schedule_id); off += 8;
    memcpy(out + off, challenge, 32); off += 32;
    wr64(out + off, timestamp); off += 8;
    wr16(out + off, (uint16_t)fwk->len); off += 2;
    memcpy(out + off, fwk->data, fwk->len); off += fwk->len;
    return off;
}

static size_t build_token_auth_resp(uint64_t token_id, uint64_t template_id,
                                    uint32_t binding_id, uint64_t schedule_id,
                                    const uint8_t challenge[32],
                                    const uint8_t nonce[32], uint64_t timestamp,
                                    int32_t atl, int32_t esl,
                                    uint8_t *out, size_t cap) {
    if (cap < 108)
        return 0;
    size_t off = 0;
    wr64(out + off, token_id); off += 8;
    wr64(out + off, template_id); off += 8;
    wr32(out + off, binding_id); off += 4;
    wr64(out + off, schedule_id); off += 8;
    memcpy(out + off, challenge, 32); off += 32;
    memcpy(out + off, nonce, 32); off += 32;
    wr64(out + off, timestamp); off += 8;
    wr32(out + off, (uint32_t)atl); off += 4;
    wr32(out + off, (uint32_t)esl); off += 4;
    return off;
}

static int rollback_pending_binding(struct fl_companion *c, uint32_t binding_id) {
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    int changed = 0;
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *b = &tmp->bindings[i];
        if (b->present && b->pending && b->bindingId == binding_id) {
            fl_co_wipe(b, sizeof *b);
            changed = 1;
            break;
        }
    }
    if (!changed) {
        fl_co_db_free(tmp);
        return 0;
    }
    recompute_refcounts(tmp);
    return commit_db(c, tmp);
}

static int rollback_pending_pair_by_binding(struct fl_companion *c,
                                            uint32_t binding_id);

static int handle_1006(struct fl_companion *c, const struct fl_co_1006_in *in,
                       struct fl_co_1006_out *out) {
    if (in->pad || in->secureProtocolId != FL_CO_PROTO_V1)
        return in->pad ? -EINVAL : -ENOSYS;
    if (find_host_req(c, in->requestId))
        return -EBUSY;
    struct host_session *slot = find_free_host(c);
    if (!slot)
        return -ENOMEM;
    struct host_session local;
    memset(&local, 0, sizeof local);
    local.used = 1;
    local.phase = HP_OFFER;
    local.request_id = in->requestId;
    int rc = random_u32(c, &local.session_id, 1);
    if (rc)
        goto fail;
    rc = fl_co_p256_generate(&c->provider, local.eph_priv, local.eph_pub);
    if (rc)
        rc = -EIO;
    if (rc)
        goto fail;
    if (fl_co_random(&c->provider, local.nonce, sizeof local.nonce)) {
        rc = -EIO;
        goto fail;
    }
    uint8_t offer[OFFER_SIZE];
    if (build_offer(c->store.identity.hostPriv, local.session_id,
                    FL_CO_PROTO_V1, FL_CO_ALG_V1, local.eph_pub, local.nonce,
                    c->store.identity.hostPub, offer)) {
        rc = -EIO;
        goto fail;
    }
    fl_co_sha256(offer, sizeof offer, local.offer_hash);
    memset(out, 0, sizeof *out);
    memcpy(out->secMessage.data, offer, OFFER_SIZE);
    out->secMessage.len = OFFER_SIZE;
    out->algorithmList.data[0] = FL_CO_ALG_V1;
    out->algorithmList.len = 1;
    *slot = local;
    fl_co_wipe(&local, sizeof local);
    fl_co_wipe(offer, sizeof offer);
    return 0;
fail:
    fl_co_wipe(&local, sizeof local);
    return rc;
}

static int handle_2002(struct fl_companion *c, const struct fl_co_2002_in *in,
                       struct fl_co_2002_out *out) {
    if (in->pad0 || in->secureProtocolId != FL_CO_PROTO_V1)
        return in->pad0 ? -EINVAL : -ENOSYS;
    if (validate_u16_array(&in->protocols) || validate_u16_array(&in->capabilities) ||
        validate_device_key(&in->companion) || validate_device_key(&in->host) ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return -EINVAL;
    if (find_comp_req(c, in->requestId))
        return -EBUSY;
    struct comp_session *slot = find_free_comp(c);
    if (!slot)
        return -ENOMEM;
    struct offer_view offer;
    int rc = parse_offer(in->secMessage.data, in->secMessage.len, &offer);
    if (rc)
        return rc;
    rc = call_trust(c, FL_CO_ROLE_HOST, &in->host, offer.identity_pub);
    if (rc)
        return rc;
    struct comp_session local;
    memset(&local, 0, sizeof local);
    local.used = 1;
    local.phase = CP_OFFER;
    local.request_id = in->requestId;
    local.session_id = offer.session_id;
    local.host_dev = in->host;
    local.comp_dev = in->companion;
    memcpy(local.host_identity_pub, offer.identity_pub, 65);
    memcpy(local.comp_identity_pub, c->store.identity.devicePub, 65);
    local.protocol_count = in->protocols.len;
    local.capability_count = in->capabilities.len;
    for (uint32_t i = 0; i < in->protocols.len; ++i)
        local.protocols[i] = in->protocols.data[i];
    for (uint32_t i = 0; i < in->capabilities.len; ++i)
        local.capabilities[i] = in->capabilities.data[i];
    uint8_t comp_eph_priv[32], comp_eph_pub[65], comp_nonce[32], shared[32];
    memset(comp_eph_priv, 0, sizeof comp_eph_priv);
    if (fl_co_p256_generate(&c->provider, comp_eph_priv, comp_eph_pub)) {
        rc = -EIO;
        goto fail;
    }
    if (fl_co_random(&c->provider, comp_nonce, sizeof comp_nonce)) {
        rc = -EIO;
        goto fail_keys;
    }
    if (fl_co_p256_ecdh(comp_eph_priv, offer.eph_pub, shared)) {
        rc = -EBADMSG;
        goto fail_keys;
    }
    if (derive_session_keys(shared, offer.nonce, comp_nonce, offer.session_id,
                            offer.eph_pub, comp_eph_pub, local.prk,
                            local.key_h2c, local.key_c2h)) {
        rc = -EIO;
        goto fail_shared;
    }
    uint8_t response[RESP_SIZE];
    if (build_response(c->store.identity.devicePriv, offer.session_id,
                       FL_CO_PROTO_V1, FL_CO_ALG_V1, comp_eph_pub, comp_nonce,
                       c->store.identity.devicePub, &in->host, &in->companion,
                       offer.hash, response)) {
        rc = -EIO;
        goto fail_shared;
    }
    memset(out, 0, sizeof *out);
    memcpy(out->secMessage.data, response, RESP_SIZE);
    out->secMessage.len = RESP_SIZE;
    out->algorithmList.data[0] = FL_CO_ALG_V1;
    out->algorithmList.len = 1;
    out->selectedAlgorithm = FL_CO_ALG_V1;
    local.tx_seq = 0;
    local.rx_seq = 0;
    *slot = local;
    fl_co_wipe(&local, sizeof local);
    fl_co_wipe(comp_eph_priv, sizeof comp_eph_priv);
    fl_co_wipe(shared, sizeof shared);
    fl_co_wipe(comp_nonce, sizeof comp_nonce);
    fl_co_wipe(response, sizeof response);
    fl_co_wipe(&offer, sizeof offer);
    return 0;
fail_shared:
    fl_co_wipe(shared, sizeof shared);
fail_keys:
    fl_co_wipe(comp_eph_priv, sizeof comp_eph_priv);
    fl_co_wipe(comp_nonce, sizeof comp_nonce);
fail:
    fl_co_wipe(&local, sizeof local);
    fl_co_wipe(&offer, sizeof offer);
    return rc;
}

static int handle_1007(struct fl_companion *c, const struct fl_co_1007_in *in,
                       struct fl_co_1007_out *out) {
    if (in->pad0 || in->pad1 || in->secureProtocolId != FL_CO_PROTO_V1)
        return (in->pad0 || in->pad1) ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    if (validate_device_key(&in->host) || validate_device_key(&in->companion) ||
        in->fwkMessage.len > FL_CO_DATA1024_CAP ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA20000_CAP) ||
        validate_pad(in->tail, sizeof in->tail))
        return -EINVAL;
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || hs->phase != HP_OFFER)
        return -ENODATA;
    struct response_view resp;
    int rc = parse_response(in->secMessage.data, in->secMessage.len, &resp);
    if (rc)
        return rc;
    if (resp.session_id != hs->session_id ||
        memcmp(&resp.host_dev, &in->host, sizeof in->host) ||
        memcmp(&resp.comp_dev, &in->companion, sizeof in->companion) ||
        !fl_co_equal(resp.offer_hash, hs->offer_hash, 32))
        return -EBADMSG;
    rc = call_trust(c, FL_CO_ROLE_COMPANION, &in->companion, resp.identity_pub);
    if (rc)
        return rc;
    uint8_t shared[32], prk[32], key_h2c[32], key_c2h[32];
    if (fl_co_p256_ecdh(hs->eph_priv, resp.eph_pub, shared))
        return -EBADMSG;
    rc = derive_session_keys(shared, hs->nonce, resp.nonce, hs->session_id,
                             hs->eph_pub, resp.eph_pub, prk, key_h2c, key_c2h);
    fl_co_wipe(shared, sizeof shared);
    if (rc) {
        fl_co_wipe(prk, sizeof prk);
        fl_co_wipe(key_h2c, sizeof key_h2c);
        fl_co_wipe(key_c2h, sizeof key_c2h);
        return rc;
    }
    uint8_t plain[1200];
    size_t plain_len = build_add_req(in->scheduleId, &in->host, &in->companion,
                                     &in->fwkMessage, plain, sizeof plain);
    if (!plain_len) {
        fl_co_wipe(prk, sizeof prk);
        fl_co_wipe(key_h2c, sizeof key_h2c);
        fl_co_wipe(key_c2h, sizeof key_c2h);
        return -EINVAL;
    }
    uint8_t message[2048];
    size_t message_len = 0;
    rc = envelope_build(c, ENV_ADD_REQ, 0, hs->session_id, 0, key_h2c,
                        c->store.identity.hostPriv, plain, plain_len,
                        message, sizeof message, &message_len);
    fl_co_wipe(plain, sizeof plain);
    if (!rc && message_len <= FL_CO_DATA20000_CAP) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        out->selectedAlgorithm = FL_CO_ALG_V1;
        memcpy(hs->prk, prk, 32);
        memcpy(hs->key_h2c, key_h2c, 32);
        memcpy(hs->key_c2h, key_c2h, 32);
        memcpy(hs->comp_eph_pub, resp.eph_pub, 65);
        hs->host_dev = in->host;
        hs->comp_dev = in->companion;
        memcpy(hs->comp_identity_pub, resp.identity_pub, 65);
        hs->schedule_id = in->scheduleId;
        hs->phase = HP_ADD_REQ;
        hs->tx_seq = 1;
        hs->rx_seq = 0;
    } else if (!rc) {
        rc = -ENOSPC;
    }
    fl_co_wipe(message, sizeof message);
    fl_co_wipe(prk, sizeof prk);
    fl_co_wipe(key_h2c, sizeof key_h2c);
    fl_co_wipe(key_c2h, sizeof key_c2h);
    fl_co_wipe(&resp, sizeof resp);
    return rc;
}

static int handle_2003(struct fl_companion *c, const struct fl_co_2003_in *in,
                       struct fl_co_2003_out *out) {
    if (in->pad || in->secureProtocolId != FL_CO_PROTO_V1)
        return in->pad ? -EINVAL : -ENOSYS;
    if (validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA20000_CAP))
        return -EINVAL;
    struct comp_session *cs = find_comp_req(c, in->requestId);
    if (!cs || cs->phase != CP_OFFER)
        return -ENODATA;
    uint8_t plain[1200];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_ADD_REQ, 0, cs->session_id, cs->rx_seq,
                           cs->key_h2c, cs->host_identity_pub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len < 170) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    uint64_t schedule_id = rd64(plain);
    struct fl_co_device_key host_dev, comp_dev;
    memcpy(&host_dev, plain + 8, 80);
    memcpy(&comp_dev, plain + 88, 80);
    uint16_t fwk_len = rd16(plain + 168);
    if (fwk_len > FL_CO_DATA1024_CAP || plain_len != 170u + fwk_len ||
        memcmp(&host_dev, &cs->host_dev, 80) ||
        memcmp(&comp_dev, &cs->comp_dev, 80)) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    (void)schedule_id;
    struct fl_co_user_key user_key;
    rc = fl_co_db_build_user_key(&cs->comp_dev, &user_key);
    if (rc) {
        fl_co_wipe(plain, sizeof plain);
        return rc;
    }
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp) {
        fl_co_wipe(plain, sizeof plain);
        return -ENOMEM;
    }
    struct fl_co_binding_record *old = NULL;
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *b = &tmp->bindings[i];
        if (b->present && b->companionUserKey.userId == user_key.userId &&
            b->companionUserKey.subProfileId == user_key.subProfileId &&
            !memcmp(&b->hostDeviceKey, &cs->host_dev, 80)) {
            old = b;
            break;
        }
    }
    uint32_t replaced_id = old ? old->bindingId : 0;
    uint32_t new_id = alloc_binding_id(tmp);
    if (!new_id) {
        fl_co_db_free(tmp);
        fl_co_wipe(plain, sizeof plain);
        return -ENOMEM;
    }
    struct fl_co_binding_record *slot = NULL;
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        if (!tmp->bindings[i].present) {
            slot = &tmp->bindings[i];
            break;
        }
    }
    if (!slot) {
        fl_co_db_free(tmp);
        fl_co_wipe(plain, sizeof plain);
        return -ENOMEM;
    }
    struct fl_co_binding_record record;
    memset(&record, 0, sizeof record);
    record.present = 1;
    record.pending = 1;
    record.isTokenValid = 0;
    record.bindingId = new_id;
    record.replacedBindingId = replaced_id;
    record.refcount = old ? old->refcount : 0;
    record.companionUserKey = user_key;
    record.hostDeviceKey = cs->host_dev;
    memcpy(record.hostIdentityPub, cs->host_identity_pub, 65);
    memcpy(record.companionIdentityPub, cs->comp_identity_pub, 65);
    if (derive_link_key(cs->prk, cs->session_id, new_id, record.linkKey)) {
        fl_co_db_free(tmp);
        fl_co_wipe(plain, sizeof plain);
        return -EIO;
    }
    *slot = record;
    struct fl_co_binding_status status;
    memset(&status, 0, sizeof status);
    status.bindingId = (int32_t)new_id;
    status.companionUserKey = user_key;
    status.hostDeviceKey = cs->host_dev;
    status.isTokenValid = 0;
    uint8_t payload[104], message[512];
    wr32(payload, new_id);
    wr32(payload + 4, replaced_id);
    memcpy(payload + 8, &status, 96);
    size_t message_len = 0;
    rc = envelope_build(c, ENV_ADD_RESP, 1, cs->session_id, cs->tx_seq,
                        cs->key_c2h, c->store.identity.devicePriv,
                        payload, sizeof payload, message, sizeof message,
                        &message_len);
    if (!rc) {
        rc = commit_db(c, tmp);
        tmp = NULL;
    }
    if (!rc) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        out->replacedBindingId = (int32_t)replaced_id;
        out->binding = status;
        cs->phase = CP_BINDING;
        cs->binding_id = new_id;
        memcpy(cs->link_key, record.linkKey, 32);
        cs->template_id = 0;
        cs->rx_seq = 1;
        ++cs->tx_seq;
    }
    fl_co_db_free(tmp);
    fl_co_wipe(message, sizeof message);
    fl_co_wipe(&record, sizeof record);
    fl_co_wipe(&status, sizeof status);
    fl_co_wipe(&plain, sizeof plain);
    return rc;
}

struct fwk_message_view {
    uint64_t template_id;
    uint32_t binding_id;
    int32_t atl;
    int32_t esl;
    uint64_t timestamp;
    uint32_t host_user_id;
    uint8_t status_hash[32];
};

static int build_fwk_message(const uint8_t sign_priv[32],
                             const struct fwk_message_view *v,
                             struct fl_co_data1024 *out) {
    uint8_t buffer[142];
    memset(buffer, 0, sizeof buffer);
    memcpy(buffer, "FLFW", 4);
    buffer[4] = 1;
    wr64(buffer + 5, v->template_id);
    wr32(buffer + 13, v->binding_id);
    wr32(buffer + 17, (uint32_t)v->atl);
    wr32(buffer + 21, (uint32_t)v->esl);
    wr64(buffer + 25, v->timestamp);
    wr32(buffer + 33, v->host_user_id);
    memcpy(buffer + 37, v->status_hash, 32);
    uint8_t signature[ENV_SIG_MAX];
    size_t sig_len = 0;
    if (fl_co_p256_sign(sign_priv, buffer, 69, signature, &sig_len))
        return -EIO;
    buffer[69] = (uint8_t)sig_len;
    memcpy(buffer + 70, signature, sig_len);
    fl_co_wipe(signature, sizeof signature);
    memset(out, 0, sizeof *out);
    memcpy(out->data, buffer, sizeof buffer);
    out->len = sizeof buffer;
    fl_co_wipe(buffer, sizeof buffer);
    return 0;
}

static int handle_1008(struct fl_companion *c, const struct fl_co_1008_in *in,
                       struct fl_co_1008_out *out) {
    if (in->pad0 || in->pad1 || in->secureProtocolId != FL_CO_PROTO_V1)
        return (in->pad0 || in->pad1) ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    if (validate_status(&in->status) ||
        validate_u16_array(&in->protocols) ||
        validate_u16_array(&in->capabilities) ||
        validate_i32_array(&in->supportedBusinessIds) ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP) ||
        validate_pad(in->tail, sizeof in->tail))
        return -EINVAL;
    if (in->status.supportedBusinessIds.len && in->supportedBusinessIds.len) {
        if (in->status.supportedBusinessIds.len != in->supportedBusinessIds.len ||
            memcmp(in->status.supportedBusinessIds.data,
                   in->supportedBusinessIds.data,
                   in->status.supportedBusinessIds.len * sizeof(int32_t)))
            return -EINVAL;
    }
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || hs->phase != HP_ADD_REQ)
        return -ENODATA;
    uint8_t plain[256];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_ADD_RESP, 1, hs->session_id, hs->rx_seq,
                           hs->key_c2h, hs->comp_identity_pub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len != 104) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    uint32_t binding_id = rd32(plain);
    uint32_t replaced_id = rd32(plain + 4);
    struct fl_co_binding_status wire_binding;
    memcpy(&wire_binding, plain + 8, sizeof wire_binding);
    fl_co_wipe(plain, sizeof plain);
    if (!binding_id || validate_binding_status(&wire_binding) ||
        wire_binding.bindingId != (int32_t)binding_id ||
        wire_binding.isTokenValid != 0 ||
        memcmp(&wire_binding.hostDeviceKey, &hs->host_dev, 80))
        return -EBADMSG;
    struct fl_co_user_key comp_user;
    rc = fl_co_db_build_user_key(&hs->comp_dev, &comp_user);
    if (rc)
        return rc;
    if (wire_binding.companionUserKey.userId != comp_user.userId ||
        wire_binding.companionUserKey.subProfileId != comp_user.subProfileId)
        return -EBADMSG;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, binding_id, 1);
    if (!binding || !binding->pending || binding->replacedBindingId != replaced_id)
        return -EBADMSG;
    uint8_t expected_link[32];
    if (derive_link_key(hs->prk, hs->session_id, binding_id, expected_link)) {
        fl_co_wipe(expected_link, sizeof expected_link);
        return -EIO;
    }
    int link_ok = fl_co_equal(expected_link, binding->linkKey, 32);
    fl_co_wipe(expected_link, sizeof expected_link);
    if (!link_ok)
        return -EBADMSG;
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    struct fl_co_binding_record *tmp_binding = find_binding(tmp, binding_id, 1);
    if (!tmp_binding || !tmp_binding->pending) {
        fl_co_db_free(tmp);
        return -EBADMSG;
    }
    uint64_t template_id = in->status.templateId;
    if (!template_id) {
        template_id = alloc_template_id(tmp);
        if (!template_id) {
            fl_co_db_free(tmp);
            return -ENOMEM;
        }
    } else if (find_companion(tmp, template_id, 1)) {
        fl_co_db_free(tmp);
        return -EEXIST;
    }
    struct fl_co_companion_record *slot = NULL;
    for (unsigned i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        if (!tmp->companions[i].present) {
            slot = &tmp->companions[i];
            break;
        }
    }
    if (!slot) {
        fl_co_db_free(tmp);
        return -ENOMEM;
    }
    uint64_t now = provider_now(c);
    struct fl_co_companion_record record;
    memset(&record, 0, sizeof record);
    record.present = 1;
    record.pending = 1;
    record.status = in->status;
    record.status.templateId = template_id;
    if (in->supportedBusinessIds.len)
        record.status.supportedBusinessIds = in->supportedBusinessIds;
    if (!record.status.addedTime)
        record.status.addedTime = now;
    record.hostSubProfileId = hs->host_dev.subProfileId;
    record.hostDeviceKey = hs->host_dev;
    record.bindingId = binding_id;
    if (derive_link_key(hs->prk, hs->session_id, binding_id, record.linkKey)) {
        fl_co_db_free(tmp);
        fl_co_wipe(&record, sizeof record);
        return -EIO;
    }
    memcpy(record.hostIdentityPub, c->store.identity.hostPub, 65);
    memcpy(record.companionIdentityPub, hs->comp_identity_pub, 65);
    struct fl_companion_auth_decision decision;
    rc = call_authorize(c, FL_CO_AUTH_PAIR_HOST, &hs->host_dev, &hs->comp_dev,
                        template_id, binding_id, 0, hs->schedule_id, now, &decision);
    if (rc) {
        fl_co_db_free(tmp);
        fl_co_wipe(&record, sizeof record);
        int rollback = rollback_pending_binding(c, binding_id);
        if (!rollback)
            clear_host(hs);
        return rollback ? rollback : rc;
    }
    *slot = record;
    ++tmp_binding->refcount;
    uint8_t status_hash[32];
    fl_co_sha256(&record.status, sizeof record.status, status_hash);
    struct fwk_message_view fwk;
    memset(&fwk, 0, sizeof fwk);
    fwk.template_id = template_id;
    fwk.binding_id = binding_id;
    fwk.atl = decision.atl;
    fwk.esl = decision.esl;
    fwk.timestamp = now;
    fwk.host_user_id = (uint32_t)record.status.hostUserId;
    memcpy(fwk.status_hash, status_hash, 32);
    struct fl_co_data1024 fwk_message;
    rc = build_fwk_message(c->store.identity.hostPriv, &fwk, &fwk_message);
    if (rc) {
        fl_co_db_free(tmp);
        fl_co_wipe(&record, sizeof record);
        fl_co_wipe(&fwk, sizeof fwk);
        return rc;
    }
    uint8_t payload[20];
    wr64(payload, template_id);
    wr32(payload + 8, binding_id);
    wr32(payload + 12, (uint32_t)decision.atl);
    wr32(payload + 16, (uint32_t)decision.esl);
    uint8_t message[512];
    size_t message_len = 0;
    rc = envelope_build(c, ENV_ADD_END, 0, hs->session_id, hs->tx_seq,
                        hs->key_h2c, c->store.identity.hostPriv,
                        payload, sizeof payload, message, sizeof message,
                        &message_len);
    if (!rc) {
        rc = commit_db(c, tmp);
        tmp = NULL;
    }
    if (!rc) {
        memset(out, 0, sizeof *out);
        out->fwkMessage = fwk_message;
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        out->templateId = template_id;
        out->atl = decision.atl;
        out->esl = decision.esl;
        clear_host(hs);
    }
    fl_co_db_free(tmp);
    fl_co_wipe(message, sizeof message);
    fl_co_wipe(&fwk_message, sizeof fwk_message);
    fl_co_wipe(&fwk, sizeof fwk);
    fl_co_wipe(status_hash, sizeof status_hash);
    fl_co_wipe(&record, sizeof record);
    return rc;
}

static int handle_2004(struct fl_companion *c, const struct fl_co_2004_in *in,
                       struct fl_co_atl_esl *out) {
    if (validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return -EINVAL;
    struct comp_session *cs = find_comp_req(c, in->requestId);
    if (!cs || cs->phase != CP_BINDING)
        return -ENODATA;
    if (in->result != 0) {
        int rc = rollback_pending_pair_by_binding(c, cs->binding_id);
        if (!rc)
            clear_comp(cs);
        return rc ? rc : -EIO;
    }
    uint8_t plain[256];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_ADD_END, 0, cs->session_id, cs->rx_seq,
                           cs->key_h2c, cs->host_identity_pub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len != 20) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    uint64_t template_id = rd64(plain);
    uint32_t binding_id = rd32(plain + 8);
    fl_co_wipe(plain, sizeof plain);
    if (!template_id || binding_id != cs->binding_id)
        return -EBADMSG;
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    struct fl_co_companion_record *companion = find_companion(tmp, template_id, 1);
    struct fl_co_binding_record *binding = find_binding(tmp, binding_id, 1);
    if (!companion || !companion->pending || companion->bindingId != binding_id ||
        !binding || !binding->pending) {
        fl_co_db_free(tmp);
        return -EBADMSG;
    }
    uint64_t now = provider_now(c);
    struct fl_companion_auth_decision decision;
    rc = call_authorize(c, FL_CO_AUTH_PAIR_COMPANION,
                        &companion->hostDeviceKey, &cs->comp_dev,
                        template_id, binding_id, 0, 0, now, &decision);
    if (rc) {
        fl_co_db_free(tmp);
        int rollback = rollback_pending_pair_by_binding(c, binding_id);
        if (!rollback)
            clear_comp(cs);
        return rollback ? rollback : rc;
    }
    uint32_t replaced_id = binding->replacedBindingId;
    struct fl_co_binding_record *old = NULL;
    if (replaced_id)
        old = find_binding(tmp, replaced_id, 1);
    companion->pending = 0;
    binding->pending = 0;
    if (old && old != binding) {
        uint32_t old_id = old->bindingId;
        for (unsigned i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
            struct fl_co_companion_record *r = &tmp->companions[i];
            if (r->present && r->bindingId == old_id)
                r->bindingId = binding_id;
        }
        fl_co_wipe(old, sizeof *old);
    }
    recompute_refcounts(tmp);
    rc = commit_db(c, tmp);
    tmp = NULL;
    fl_co_db_free(tmp);
    if (!rc) {
        memset(out, 0, sizeof *out);
        out->atl = decision.atl;
        out->esl = decision.esl;
        clear_comp(cs);
    }
    return rc;
}

static int rollback_pending_pair_by_binding(struct fl_companion *c,
                                            uint32_t binding_id) {
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    for (unsigned i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        struct fl_co_companion_record *r = &tmp->companions[i];
        if (r->present && r->pending && r->bindingId == binding_id)
            fl_co_wipe(r, sizeof *r);
    }
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *b = &tmp->bindings[i];
        if (b->present && b->pending && b->bindingId == binding_id) {
            fl_co_wipe(b, sizeof *b);
            break;
        }
    }
    recompute_refcounts(tmp);
    return commit_db(c, tmp);
}

static int handle_1003(struct fl_companion *c, const struct fl_co_1003_in *in,
                       struct fl_co_1003_out *out) {
    if (in->userId < 0)
        return -EINVAL;
    if (find_host_req(c, in->requestId))
        return -EBUSY;
    struct host_session *slot = find_free_host(c);
    if (!slot)
        return -ENOMEM;
    struct host_session local;
    memset(&local, 0, sizeof local);
    local.used = 1;
    local.phase = HP_CHECK;
    local.request_id = in->requestId;
    local.check_user_id = in->userId;
    local.created_at = provider_now(c);
    int rc = random_u64_nonzero(c, &local.check_challenge);
    if (rc)
        goto fail;
    if (fl_co_random(&c->provider, local.check_salt, 32)) {
        rc = -EIO;
        goto fail;
    }
    memset(out, 0, sizeof *out);
    out->challenge = local.check_challenge;
    memcpy(out->salt.data, local.check_salt, 32);
    out->salt.len = 32;
    *slot = local;
    fl_co_wipe(&local, sizeof local);
    return 0;
fail:
    fl_co_wipe(&local, sizeof local);
    return rc;
}

static int handle_1004(struct fl_companion *c, const struct fl_co_1004_in *in,
                       struct fl_co_check_out *out) {
    if (in->pad0 || in->pad1 || in->secureProtocolId != FL_CO_PROTO_V1 ||
        !in->templateId || validate_u16_array(&in->protocols) ||
        validate_u16_array(&in->capabilities) ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return (in->secureProtocolId != FL_CO_PROTO_V1 && !in->pad0 && !in->pad1)
                   ? -ENOSYS : -EINVAL;
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || hs->phase != HP_CHECK)
        return -ENODATA;
    uint64_t now = provider_now(c);
    if (now < hs->created_at || now - hs->created_at > FL_CO_CHECK_TTL) {
        clear_host(hs);
        return -ETIMEDOUT;
    }
    struct fl_co_companion_record *companion =
        find_companion(c->store.db, in->templateId, 0);
    if (!companion)
        return -ENOENT;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, companion->bindingId, 0);
    if (!binding)
        return -ENOENT;
    if (companion->status.hostUserId != hs->check_user_id)
        return -EACCES;
    uint8_t plain[128];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_CHECK_RESP, 1, binding->bindingId,
                           binding->seqC2H, binding->linkKey,
                           binding->companionIdentityPub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len != 84) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    uint32_t binding_id = rd32(plain);
    uint64_t challenge = rd64(plain + 4);
    uint8_t salt[32], list_hash[32], expected_hash[32];
    memcpy(salt, plain + 12, 32);
    memcpy(list_hash, plain + 44, 32);
    uint64_t timestamp = rd64(plain + 76);
    fl_co_wipe(plain, sizeof plain);
    hash_lists(&in->protocols, &in->capabilities, expected_hash);
    if (binding_id != binding->bindingId ||
        challenge != hs->check_challenge ||
        !fl_co_equal(salt, hs->check_salt, 32) ||
        !fl_co_equal(list_hash, expected_hash, 32)) {
        fl_co_wipe(expected_hash, sizeof expected_hash);
        return -EBADMSG;
    }
    fl_co_wipe(expected_hash, sizeof expected_hash);
    if (timestamp > now + FL_CO_CLOCK_WINDOW ||
        now > timestamp + FL_CO_CHECK_TTL) return -ETIMEDOUT;
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    struct fl_co_binding_record *tmp_binding = find_binding(tmp, binding->bindingId, 0);
    if (!tmp_binding) {
        fl_co_db_free(tmp);
        return -ENODATA;
    }
    ++tmp_binding->seqC2H;
    rc = commit_db(c, tmp);
    if (rc)
        return rc;
    memset(out, 0, sizeof *out);
    out->placeholder = 1;
    clear_host(hs);
    return 0;
}

static int handle_2001(struct fl_companion *c, const struct fl_co_2001_in *in,
                       struct fl_co_message_out *out) {
    if (in->bindingId <= 0 || in->pad0 || in->pad1[0] || in->pad1[1] ||
        in->pad1[2] || in->pad1[3] || in->secureProtocolId != FL_CO_PROTO_V1 ||
        validate_u16_array(&in->protocols) || validate_u16_array(&in->capabilities) ||
        in->salt.len != 32 || validate_sec_message(in->secMessage.data,
                                                   in->secMessage.len,
                                                   FL_CO_DATA1024_CAP) ||
        validate_pad(in->tail, sizeof in->tail))
        return (in->secureProtocolId != FL_CO_PROTO_V1 && !in->pad0) ? -ENOSYS : -EINVAL;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, (uint32_t)in->bindingId, 0);
    if (!binding)
        return -ENOENT;
    if (memcmp(binding->companionIdentityPub, c->store.identity.devicePub, 65))
        return -EACCES;
    struct fl_co_db *tmp = NULL;
    if (!(in->secMessage.len == 0 ||
          (in->secMessage.len == 1 && in->secMessage.data[0] == 0))) {
        uint8_t plain[128];
        size_t plain_len = 0;
        int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                               ENV_CHECK_REQ, 0, binding->bindingId,
                               binding->seqH2C, binding->linkKey,
                               binding->hostIdentityPub,
                               plain, sizeof plain, &plain_len);
        if (rc)
            return rc;
        if (plain_len != 40 || rd64(plain) != in->challenge ||
            memcmp(plain + 8, in->salt.data, 32)) {
            fl_co_wipe(plain, sizeof plain);
            return -EBADMSG;
        }
        fl_co_wipe(plain, sizeof plain);
        tmp = fl_co_db_clone(c->store.db);
        if (!tmp)
            return -ENOMEM;
        struct fl_co_binding_record *tmp_binding =
            find_binding(tmp, (uint32_t)in->bindingId, 0);
        if (!tmp_binding) {
            fl_co_db_free(tmp);
            return -ENODATA;
        }
        ++tmp_binding->seqH2C;
        rc = commit_db(c, tmp);
        if (rc)
            return rc;
        binding = find_binding(c->store.db, (uint32_t)in->bindingId, 0);
        if (!binding)
            return -ENODATA;
    }
    uint8_t list_hash[32];
    hash_lists(&in->protocols, &in->capabilities, list_hash);
    uint8_t payload[84];
    size_t payload_len = build_check_resp((uint32_t)in->bindingId, in->challenge,
                                           in->salt.data, list_hash,
                                           provider_now(c), payload, sizeof payload);
    fl_co_wipe(list_hash, sizeof list_hash);
    if (!payload_len)
        return -EINVAL;
    uint8_t message[512];
    size_t message_len = 0;
    int rc = envelope_build(c, ENV_CHECK_RESP, 1, (uint32_t)in->bindingId,
                            binding->seqC2H, binding->linkKey,
                            c->store.identity.devicePriv,
                            payload, payload_len, message, sizeof message,
                            &message_len);
    fl_co_wipe(payload, sizeof payload);
    if (!rc && message_len > FL_CO_DATA1024_CAP)
        rc = -ENOSPC;
    if (!rc) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
    }
    fl_co_wipe(message, sizeof message);
    return rc;
}

static int handle_1011(struct fl_companion *c, const struct fl_co_1011_in *in,
                       struct fl_co_message_out *out) {
    if (in->pad0 || !in->templateId || in->fwkMessage.len > FL_CO_DATA1024_CAP ||
        validate_pad(in->tail, sizeof in->tail))
        return -EINVAL;
    if (find_host_req(c, in->requestId))
        return -EBUSY;
    struct fl_co_companion_record *companion =
        find_companion(c->store.db, in->templateId, 0);
    if (!companion)
        return -ENOENT;
    if (!companion->status.isValid)
        return -EACCES;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, companion->bindingId, 0);
    if (!binding)
        return -ENOENT;
    if (binding->token.state == FL_CO_TOKEN_PENDING)
        return -EBUSY;
    struct host_session *slot = find_free_host(c);
    if (!slot)
        return -ENOMEM;
    struct host_session local;
    memset(&local, 0, sizeof local);
    local.used = 1;
    local.phase = HP_TOKEN_PRE;
    local.request_id = in->requestId;
    local.binding_id = binding->bindingId;
    local.template_id = in->templateId;
    int rc = random_u64_nonzero(c, &local.token_id);
    if (rc)
        goto fail;
    if (binding->token.state == FL_CO_TOKEN_ACTIVE &&
        local.token_id == binding->token.tokenId) {
        rc = random_u64_nonzero(c, &local.token_id);
        if (rc)
            goto fail;
    }
    local.issued_at = provider_now(c);
    local.validity = FL_CO_TOKEN_VALIDITY;
    if (fl_co_random(&c->provider, local.challenge, 32)) {
        rc = -EIO;
        goto fail;
    }
    uint8_t payload[1200];
    size_t payload_len = build_token_pre_req(local.token_id, local.template_id,
                                             local.binding_id, local.issued_at,
                                             local.validity, &in->fwkMessage,
                                             payload, sizeof payload);
    if (!payload_len) {
        rc = -EINVAL;
        goto fail;
    }
    uint8_t message[1024];
    size_t message_len = 0;
    rc = envelope_build(c, ENV_TOKEN_PRE_REQ, 0, binding->bindingId,
                        binding->seqH2C, binding->linkKey,
                        c->store.identity.hostPriv, payload, payload_len,
                        message, sizeof message, &message_len);
    fl_co_wipe(payload, sizeof payload);
    if (!rc) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        *slot = local;
    }
    fl_co_wipe(message, sizeof message);
    fl_co_wipe(&local, sizeof local);
    return rc;
fail:
    fl_co_wipe(&local, sizeof local);
    return rc;
}

static int handle_2006(struct fl_companion *c, const struct fl_co_2006_in *in,
                       struct fl_co_message_out *out) {
    if (in->bindingId <= 0 || in->pad || in->secureProtocolId != FL_CO_PROTO_V1 ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return in->pad ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    if (find_comp_req(c, in->requestId))
        return -EBUSY;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, (uint32_t)in->bindingId, 0);
    if (!binding)
        return -ENOENT;
    if (memcmp(binding->companionIdentityPub, c->store.identity.devicePub, 65))
        return -EACCES;
    if (binding->token.state == FL_CO_TOKEN_PENDING)
        return -EBUSY;
    struct comp_session *slot = find_free_comp(c);
    if (!slot)
        return -ENOMEM;
    uint8_t plain[1200];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_TOKEN_PRE_REQ, 0, (uint32_t)in->bindingId,
                           binding->seqH2C, binding->linkKey,
                           binding->hostIdentityPub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len < 34) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    uint64_t token_id = rd64(plain);
    uint64_t template_id = rd64(plain + 8);
    uint32_t binding_id = rd32(plain + 16);
    uint64_t issued_at = rd64(plain + 20);
    uint32_t validity = rd32(plain + 28);
    uint16_t fwk_len = rd16(plain + 32);
    if (!token_id || !template_id || binding_id != (uint32_t)in->bindingId ||
        !validity || fwk_len > FL_CO_DATA1024_CAP ||
        plain_len != 34u + fwk_len) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    fl_co_wipe(plain, sizeof plain);
    struct fl_co_companion_record *companion =
        find_companion(c->store.db, template_id, 0);
    if (!companion || companion->bindingId != binding_id ||
        !companion->status.isValid)
        return -EACCES;
    struct comp_session local;
    memset(&local, 0, sizeof local);
    local.used = 1;
    local.phase = CP_TOKEN_PRE;
    local.request_id = in->requestId;
    local.session_id = binding_id;
    local.binding_id = binding_id;
    local.template_id = template_id;
    local.token_id = token_id;
    local.issued_at = issued_at;
    local.validity = validity;
    local.host_dev = companion->hostDeviceKey;
    local.comp_dev = companion->status.companionDeviceKey;
    memcpy(local.host_identity_pub, binding->hostIdentityPub, 65);
    memcpy(local.comp_identity_pub, binding->companionIdentityPub, 65);
    memcpy(local.link_key, binding->linkKey, 32);
    uint8_t nonce[32], payload[52], message[512];
    memset(nonce, 0, sizeof nonce);
    memset(payload, 0, sizeof payload);
    memset(message, 0, sizeof message);
    if (fl_co_random(&c->provider, nonce, sizeof nonce)) {
        rc = -EIO;
        goto fail_plain;
    }
    size_t payload_len = build_token_pre_resp(token_id, template_id, binding_id,
                                               nonce, payload, sizeof payload);
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp) {
        rc = -ENOMEM;
        goto fail_plain;
    }
    struct fl_co_binding_record *tmp_binding =
        find_binding(tmp, binding_id, 0);
    if (!tmp_binding) {
        fl_co_db_free(tmp);
        rc = -ENODATA;
        goto fail_plain;
    }
    uint32_t seq_c2h = tmp_binding->seqC2H;
    ++tmp_binding->seqH2C;
    size_t message_len = 0;
    rc = envelope_build(c, ENV_TOKEN_PRE_RESP, 1, binding_id, seq_c2h,
                        local.link_key, c->store.identity.devicePriv,
                        payload, payload_len, message, sizeof message,
                        &message_len);
    fl_co_wipe(payload, sizeof payload);
    fl_co_wipe(nonce, sizeof nonce);
    if (!rc)
        rc = commit_db(c, tmp);
    else
        fl_co_db_free(tmp);
    if (!rc) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        *slot = local;
    }
    fl_co_wipe(message, sizeof message);
    fl_co_wipe(&local, sizeof local);
    return rc;
fail_plain:
    fl_co_wipe(payload, sizeof payload);
    fl_co_wipe(nonce, sizeof nonce);
    fl_co_wipe(&local, sizeof local);
    return rc;
}

static int handle_1012(struct fl_companion *c, const struct fl_co_1012_in *in,
                       struct fl_co_message_out *out) {
    if (in->pad || in->secureProtocolId != FL_CO_PROTO_V1 ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return in->pad ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || hs->phase != HP_TOKEN_PRE)
        return -ENODATA;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, hs->binding_id, 0);
    if (!binding)
        return -ENOENT;
    uint8_t plain[128];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_TOKEN_PRE_RESP, 1, binding->bindingId,
                           binding->seqC2H, binding->linkKey,
                           binding->companionIdentityPub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len != 52 || rd64(plain) != hs->token_id ||
        rd64(plain + 8) != hs->template_id ||
        rd32(plain + 16) != hs->binding_id) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    fl_co_wipe(plain, sizeof plain);
    uint8_t payload[32];
    size_t payload_len = build_token_issue_req(hs->token_id, hs->template_id,
                                               hs->binding_id, hs->issued_at,
                                               hs->validity, payload, sizeof payload);
    uint8_t message[512];
    size_t message_len = 0;
    rc = envelope_build(c, ENV_TOKEN_ISSUE_REQ, 0, hs->binding_id,
                        binding->seqH2C, binding->linkKey,
                        c->store.identity.hostPriv, payload, payload_len,
                        message, sizeof message, &message_len);
    fl_co_wipe(payload, sizeof payload);
    if (!rc) {
        struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
        if (!tmp) {
            rc = -ENOMEM;
        } else {
            struct fl_co_binding_record *tmp_binding =
                find_binding(tmp, hs->binding_id, 0);
            if (!tmp_binding) {
                fl_co_db_free(tmp);
                rc = -ENODATA;
            } else {
                ++tmp_binding->seqC2H;
                rc = commit_db(c, tmp);
            }
        }
    }
    if (!rc) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        hs->phase = HP_TOKEN_BEGUN;
    }
    fl_co_wipe(message, sizeof message);
    return rc;
}

static int handle_2007(struct fl_companion *c, const struct fl_co_1012_in *in,
                       struct fl_co_2007_out *out) {
    if (in->pad || in->secureProtocolId != FL_CO_PROTO_V1 ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return in->pad ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    struct comp_session *cs = find_comp_req(c, in->requestId);
    if (!cs || cs->phase != CP_TOKEN_PRE)
        return -ENODATA;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, cs->binding_id, 0);
    if (!binding)
        return -ENOENT;
    uint8_t plain[128];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_TOKEN_ISSUE_REQ, 0, binding->bindingId,
                           binding->seqH2C, binding->linkKey,
                           binding->hostIdentityPub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len != 32 || rd64(plain) != cs->token_id ||
        rd64(plain + 8) != cs->template_id ||
        rd32(plain + 16) != cs->binding_id ||
        rd64(plain + 20) != cs->issued_at ||
        rd32(plain + 28) != cs->validity) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    fl_co_wipe(plain, sizeof plain);
    uint64_t now = provider_now(c);
    if (now < cs->issued_at || now - cs->issued_at > cs->validity)
        return -ETIMEDOUT;
    struct fl_companion_auth_decision decision;
    rc = call_authorize(c, FL_CO_AUTH_TOKEN_ISSUE_COMPANION,
                        &cs->host_dev, &cs->comp_dev, cs->template_id,
                        cs->binding_id, cs->token_id, 0, now, &decision);
    if (rc)
        return rc;
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    struct fl_co_binding_record *tmp_binding =
        find_binding(tmp, cs->binding_id, 0);
    if (!tmp_binding) {
        fl_co_db_free(tmp);
        return -ENODATA;
    }
    uint32_t seq_c2h = tmp_binding->seqC2H;
    uint8_t secret[32];
    if (fl_co_random(&c->provider, secret, sizeof secret)) {
        fl_co_wipe(secret, sizeof secret);
        fl_co_db_free(tmp);
        return -EIO;
    }
    ++tmp_binding->seqH2C;
    fl_co_wipe(&tmp_binding->token, sizeof tmp_binding->token);
    tmp_binding->token.state = FL_CO_TOKEN_PENDING;
    tmp_binding->token.tokenId = cs->token_id;
    tmp_binding->token.issuedAt = cs->issued_at;
    tmp_binding->token.validity = cs->validity;
    tmp_binding->token.atl = decision.atl;
    tmp_binding->token.esl = decision.esl;
    tmp_binding->token.requestId = (uint32_t)cs->request_id;
    memcpy(tmp_binding->token.secret, secret, 32);
    tmp_binding->isTokenValid = 0;
    fl_co_wipe(secret, sizeof secret);
    uint8_t payload[48], message[512];
    size_t payload_len = build_token_issued_resp(cs->token_id, cs->template_id,
                                                  cs->binding_id, cs->issued_at,
                                                  cs->validity, decision.atl,
                                                  decision.esl, payload,
                                                  sizeof payload);
    size_t message_len = 0;
    rc = envelope_build(c, ENV_TOKEN_ISSUED_RESP, 1, cs->binding_id, seq_c2h,
                        cs->link_key, c->store.identity.devicePriv,
                        payload, payload_len, message, sizeof message,
                        &message_len);
    fl_co_wipe(payload, sizeof payload);
    if (!rc)
        rc = commit_db(c, tmp);
    else
        fl_co_db_free(tmp);
    if (!rc) {
        memset(out, 0, sizeof *out);
        out->atl = decision.atl;
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        cs->phase = CP_TOKEN_ISSUED;
    }
    fl_co_wipe(message, sizeof message);
    return rc;
}

static void clear_comp_by_token(struct fl_companion *c, uint64_t token_id) {
    for (unsigned i = 0; i < FL_CO_COMP_SESSIONS; ++i) {
        struct comp_session *s = &c->comp[i];
        if (s->used && (s->phase == CP_TOKEN_PRE || s->phase == CP_TOKEN_ISSUED) &&
            s->token_id == token_id)
            clear_comp(s);
    }
}

static int rollback_pending_token(struct fl_companion *c, uint32_t binding_id,
                                  uint64_t token_id, uint32_t request_id) {
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    struct fl_co_binding_record *binding = find_binding(tmp, binding_id, 0);
    if (!binding) {
        fl_co_db_free(tmp);
        return 0;
    }
    (void)request_id;
    if (binding->token.state == FL_CO_TOKEN_PENDING &&
        binding->token.tokenId == token_id) {
        fl_co_wipe(&binding->token, sizeof binding->token);
        binding->isTokenValid = 0;
        return commit_db(c, tmp);
    }
    fl_co_db_free(tmp);
    return 0;
}

static int handle_1013(struct fl_companion *c, const struct fl_co_1012_in *in,
                       struct fl_co_1013_out *out) {
    if (in->pad || in->secureProtocolId != FL_CO_PROTO_V1 ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return in->pad ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || hs->phase != HP_TOKEN_BEGUN)
        return -ENODATA;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, hs->binding_id, 0);
    if (!binding)
        return -ENOENT;
    uint8_t plain[128];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_TOKEN_ISSUED_RESP, 1, binding->bindingId,
                           binding->seqC2H, binding->linkKey,
                           binding->companionIdentityPub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len != 40 || rd64(plain) != hs->token_id ||
        rd64(plain + 8) != hs->template_id ||
        rd32(plain + 16) != hs->binding_id ||
        rd64(plain + 20) != hs->issued_at ||
        rd32(plain + 28) != hs->validity) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    fl_co_wipe(plain, sizeof plain);
    if (binding->token.state != FL_CO_TOKEN_PENDING ||
        binding->token.tokenId != hs->token_id)
        return -EBADMSG;
    uint64_t now = provider_now(c);
    struct fl_companion_auth_decision decision;
    rc = call_authorize(c, FL_CO_AUTH_TOKEN_ISSUE_HOST,
                        &hs->host_dev, &hs->comp_dev, hs->template_id,
                        hs->binding_id, hs->token_id, 0, now, &decision);
    if (rc) {
        int rollback = rollback_pending_token(c, hs->binding_id, hs->token_id,
                                              (uint32_t)hs->request_id);
        if (!rollback) {
            clear_comp_by_token(c, hs->token_id);
            clear_host(hs);
        }
        return rollback ? rollback : rc;
    }
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    struct fl_co_binding_record *tmp_binding =
        find_binding(tmp, hs->binding_id, 0);
    if (!tmp_binding) {
        fl_co_db_free(tmp);
        return -ENODATA;
    }
    ++tmp_binding->seqC2H;
    tmp_binding->token.state = FL_CO_TOKEN_ACTIVE;
    tmp_binding->isTokenValid = 1;
    rc = commit_db(c, tmp);
    if (rc)
        return rc;
    uint64_t token_id = hs->token_id;
    memset(out, 0, sizeof *out);
    out->atl = decision.atl;
    clear_host(hs);
    clear_comp_by_token(c, token_id);
    return 0;
}

static int handle_1014(struct fl_companion *c, const struct fl_co_cancel_in *in,
                       struct fl_co_placeholder_out *out) {
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || (hs->phase != HP_TOKEN_PRE && hs->phase != HP_TOKEN_BEGUN))
        return -ENOENT;
    int rc = 0;
    if (hs->phase == HP_TOKEN_BEGUN) {
        rc = rollback_pending_token(c, hs->binding_id, hs->token_id,
                                    (uint32_t)hs->request_id);
        if (rc)
            return rc;
        clear_comp_by_token(c, hs->token_id);
    }
    clear_host(hs);
    memset(out, 0, sizeof *out);
    out->value = 1;
    return 0;
}

static int handle_2008(struct fl_companion *c, const struct fl_co_cancel_in *in,
                       struct fl_co_placeholder_out *out) {
    struct comp_session *cs = find_comp_req(c, in->requestId);
    if (!cs || (cs->phase != CP_TOKEN_PRE && cs->phase != CP_TOKEN_ISSUED))
        return -ENOENT;
    int rc = 0;
    if (cs->phase == CP_TOKEN_ISSUED) {
        rc = rollback_pending_token(c, cs->binding_id, cs->token_id,
                                    (uint32_t)cs->request_id);
        if (rc)
            return rc;
    }
    clear_comp(cs);
    memset(out, 0, sizeof *out);
    out->value = 1;
    return 0;
}

static int handle_1015(struct fl_companion *c, const struct fl_co_1015_in *in,
                       struct fl_co_message_out *out) {
    if (in->pad0 || in->pad1 || in->secureProtocolId != FL_CO_PROTO_V1 ||
        !in->templateId || in->fwkMessage.len > FL_CO_DATA1024_CAP)
        return in->pad0 || in->pad1 ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    if (find_host_req(c, in->requestId))
        return -EBUSY;
    struct fl_co_companion_record *companion =
        find_companion(c->store.db, in->templateId, 0);
    if (!companion || !companion->status.isValid)
        return -EACCES;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, companion->bindingId, 0);
    if (!binding)
        return -ENOENT;
    if (binding->token.state != FL_CO_TOKEN_ACTIVE || !binding->isTokenValid)
        return -EACCES;
    uint64_t now = provider_now(c);
    if (now < binding->token.issuedAt ||
        now - binding->token.issuedAt > binding->token.validity)
        return -ETIMEDOUT;
    struct host_session *slot = find_free_host(c);
    if (!slot)
        return -ENOMEM;
    struct host_session local;
    memset(&local, 0, sizeof local);
    local.used = 1;
    local.phase = HP_TOKEN_AUTH;
    local.request_id = in->requestId;
    local.binding_id = binding->bindingId;
    local.template_id = in->templateId;
    local.token_id = binding->token.tokenId;
    local.schedule_id = in->scheduleId;
    local.issued_at = now;
    local.host_dev = companion->hostDeviceKey;
    local.comp_dev = companion->status.companionDeviceKey;
    if (fl_co_random(&c->provider, local.challenge, 32)) {
        fl_co_wipe(&local, sizeof local);
        return -EIO;
    }
    uint8_t payload[1200];
    size_t payload_len = build_token_auth_req(local.token_id, local.template_id,
                                               local.binding_id, local.schedule_id,
                                               local.challenge, now,
                                               &in->fwkMessage, payload,
                                               sizeof payload);
    if (!payload_len) {
        fl_co_wipe(&local, sizeof local);
        return -EINVAL;
    }
    uint8_t message[1024];
    size_t message_len = 0;
    int rc = envelope_build(c, ENV_TOKEN_AUTH_REQ, 0, binding->bindingId,
                            binding->seqH2C, binding->linkKey,
                            c->store.identity.hostPriv, payload, payload_len,
                            message, sizeof message, &message_len);
    fl_co_wipe(payload, sizeof payload);
    if (!rc) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
        *slot = local;
    }
    fl_co_wipe(message, sizeof message);
    fl_co_wipe(&local, sizeof local);
    return rc;
}

static int handle_2009(struct fl_companion *c, const struct fl_co_2009_in *in,
                       struct fl_co_message_out *out) {
    if (in->bindingId <= 0 || in->pad || in->secureProtocolId != FL_CO_PROTO_V1 ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return in->pad ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, (uint32_t)in->bindingId, 0);
    if (!binding)
        return -ENOENT;
    if (memcmp(binding->companionIdentityPub, c->store.identity.devicePub, 65))
        return -EACCES;
    uint8_t plain[1200];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_TOKEN_AUTH_REQ, 0, (uint32_t)in->bindingId,
                           binding->seqH2C, binding->linkKey,
                           binding->hostIdentityPub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len < 70) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    uint64_t token_id = rd64(plain);
    uint64_t template_id = rd64(plain + 8);
    uint32_t binding_id = rd32(plain + 16);
    uint64_t schedule_id = rd64(plain + 20);
    uint8_t challenge[32];
    memcpy(challenge, plain + 28, 32);
    uint64_t timestamp = rd64(plain + 60);
    uint16_t fwk_len = rd16(plain + 68);
    if (!token_id || !template_id || binding_id != (uint32_t)in->bindingId ||
        fwk_len > FL_CO_DATA1024_CAP || plain_len != 70u + fwk_len) {
        fl_co_wipe(plain, sizeof plain);
        fl_co_wipe(challenge, sizeof challenge);
        return -EBADMSG;
    }
    fl_co_wipe(plain, sizeof plain);
    uint64_t now = provider_now(c);
    if (timestamp > now + FL_CO_CLOCK_WINDOW ||
        now > timestamp + FL_CO_CLOCK_WINDOW) {
        fl_co_wipe(challenge, sizeof challenge);
        return -ETIMEDOUT;
    }
    struct fl_co_companion_record *companion =
        find_companion(c->store.db, template_id, 0);
    if (!companion || companion->bindingId != binding_id ||
        !companion->status.isValid) {
        fl_co_wipe(challenge, sizeof challenge);
        return -EACCES;
    }
    if (binding->token.state != FL_CO_TOKEN_ACTIVE || !binding->isTokenValid ||
        binding->token.tokenId != token_id ||
        now < binding->token.issuedAt ||
        now - binding->token.issuedAt > binding->token.validity) {
        fl_co_wipe(challenge, sizeof challenge);
        return -EACCES;
    }
    struct fl_companion_auth_decision decision;
    rc = call_authorize(c, FL_CO_AUTH_TOKEN_AUTH_COMPANION,
                        &binding->hostDeviceKey, &companion->status.companionDeviceKey,
                        template_id, binding_id, token_id, schedule_id, now,
                        &decision);
    if (rc) {
        fl_co_wipe(challenge, sizeof challenge);
        return rc;
    }
    uint8_t nonce[32], payload[120];
    if (fl_co_random(&c->provider, nonce, sizeof nonce)) {
        fl_co_wipe(nonce, sizeof nonce);
        fl_co_wipe(challenge, sizeof challenge);
        return -EIO;
    }
    size_t payload_len = build_token_auth_resp(token_id, template_id, binding_id,
                                                schedule_id, challenge, nonce,
                                                now, decision.atl, decision.esl,
                                                payload, sizeof payload);
    fl_co_wipe(challenge, sizeof challenge);
    fl_co_wipe(nonce, sizeof nonce);
    uint8_t message[512];
    size_t message_len = 0;
    rc = envelope_build(c, ENV_TOKEN_AUTH_RESP, 1, binding_id,
                        binding->seqC2H, binding->linkKey,
                        c->store.identity.devicePriv, payload, payload_len,
                        message, sizeof message, &message_len);
    fl_co_wipe(payload, sizeof payload);
    if (!rc) {
        struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
        if (!tmp) {
            rc = -ENOMEM;
        } else {
            struct fl_co_binding_record *tmp_binding =
                find_binding(tmp, binding_id, 0);
            if (!tmp_binding) {
                fl_co_db_free(tmp);
                rc = -ENODATA;
            } else {
                ++tmp_binding->seqH2C;
                rc = commit_db(c, tmp);
            }
        }
    }
    if (!rc) {
        memset(out, 0, sizeof *out);
        memcpy(out->secMessage.data, message, message_len);
        out->secMessage.len = (uint32_t)message_len;
    }
    fl_co_wipe(message, sizeof message);
    return rc;
}

static int build_flta_proof(const uint8_t sign_priv[32], uint64_t token_id,
                            uint64_t template_id, uint32_t binding_id,
                            uint64_t schedule_id, uint64_t timestamp,
                            int32_t atl, int32_t esl,
                            struct fl_co_data1024 *out) {
    uint8_t buffer[138];
    memset(buffer, 0, sizeof buffer);
    memcpy(buffer, "FLTA", 4);
    buffer[4] = 1;
    wr64(buffer + 5, token_id);
    wr64(buffer + 13, template_id);
    wr32(buffer + 21, binding_id);
    wr64(buffer + 25, schedule_id);
    wr64(buffer + 33, timestamp);
    wr32(buffer + 41, (uint32_t)atl);
    wr32(buffer + 45, (uint32_t)esl);
    uint8_t signature[ENV_SIG_MAX];
    size_t sig_len = 0;
    if (fl_co_p256_sign(sign_priv, buffer, 49, signature, &sig_len))
        return -EIO;
    buffer[49] = (uint8_t)sig_len;
    memcpy(buffer + 50, signature, sig_len);
    fl_co_wipe(signature, sizeof signature);
    memset(out, 0, sizeof *out);
    memcpy(out->data, buffer, sizeof buffer);
    out->len = sizeof buffer;
    fl_co_wipe(buffer, sizeof buffer);
    return 0;
}

static int handle_1016(struct fl_companion *c, const struct fl_co_1016_in *in,
                       struct fl_co_message_out *out) {
    if (in->pad0 || in->pad1 || in->secureProtocolId != FL_CO_PROTO_V1 ||
        !in->templateId ||
        validate_sec_message(in->secMessage.data, in->secMessage.len, FL_CO_DATA1024_CAP))
        return in->pad0 || in->pad1 ? -EINVAL :
               (in->secureProtocolId != FL_CO_PROTO_V1 ? -ENOSYS : -EINVAL);
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || hs->phase != HP_TOKEN_AUTH || hs->template_id != in->templateId)
        return -ENODATA;
    struct fl_co_binding_record *binding =
        find_binding(c->store.db, hs->binding_id, 0);
    if (!binding)
        return -ENOENT;
    uint8_t plain[128];
    size_t plain_len = 0;
    int rc = envelope_open(in->secMessage.data, in->secMessage.len,
                           ENV_TOKEN_AUTH_RESP, 1, binding->bindingId,
                           binding->seqC2H, binding->linkKey,
                           binding->companionIdentityPub,
                           plain, sizeof plain, &plain_len);
    if (rc)
        return rc;
    if (plain_len != 108 || rd64(plain) != hs->token_id ||
        rd64(plain + 8) != hs->template_id ||
        rd32(plain + 16) != hs->binding_id ||
        rd64(plain + 20) != hs->schedule_id ||
        memcmp(plain + 28, hs->challenge, 32)) {
        fl_co_wipe(plain, sizeof plain);
        return -EBADMSG;
    }
    uint64_t timestamp = rd64(plain + 92);
    fl_co_wipe(plain, sizeof plain);
    uint64_t now = provider_now(c);
    if (timestamp > now + FL_CO_CLOCK_WINDOW ||
        now > timestamp + FL_CO_CLOCK_WINDOW)
        return -ETIMEDOUT;
    if (binding->token.state != FL_CO_TOKEN_ACTIVE || !binding->isTokenValid ||
        binding->token.tokenId != hs->token_id ||
        now < binding->token.issuedAt ||
        now - binding->token.issuedAt > binding->token.validity)
        return -EACCES;
    struct fl_companion_auth_decision decision;
    rc = call_authorize(c, FL_CO_AUTH_TOKEN_AUTH_HOST,
                        &hs->host_dev, &hs->comp_dev, hs->template_id,
                        hs->binding_id, hs->token_id, hs->schedule_id, now,
                        &decision);
    if (rc)
        return rc;
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    struct fl_co_binding_record *tmp_binding =
        find_binding(tmp, hs->binding_id, 0);
    if (!tmp_binding) {
        fl_co_db_free(tmp);
        return -ENODATA;
    }
    ++tmp_binding->seqC2H;
    rc = commit_db(c, tmp);
    if (rc)
        return rc;
    struct fl_co_data1024 proof;
    rc = build_flta_proof(c->store.identity.hostPriv, hs->token_id,
                          hs->template_id, hs->binding_id, hs->schedule_id,
                          now, decision.atl, decision.esl, &proof);
    if (!rc) {
        memset(out, 0, sizeof *out);
        out->secMessage = proof;
    }
    fl_co_wipe(&proof, sizeof proof);
    clear_host(hs);
    return rc;
}

static int handle_sync_user_keys(struct fl_companion *c,
                                 const struct fl_co_sync_user_keys_in *in,
                                 struct fl_co_placeholder_out *out) {
    if (in->count > FL_CO_MAX_USER_KEYS ||
        in->active.userId < 0 || in->active.subProfileId < 0)
        return -EINVAL;
    for (uint32_t i = 0; i < in->count; ++i) {
        if (in->keys[i].userId < 0 || in->keys[i].subProfileId < 0)
            return -EINVAL;
        for (uint32_t j = 0; j < i; ++j) {
            if (in->keys[i].userId == in->keys[j].userId &&
                in->keys[i].subProfileId == in->keys[j].subProfileId)
                return -EINVAL;
        }
    }
    struct fl_co_db *tmp = fl_co_db_clone(c->store.db);
    if (!tmp)
        return -ENOMEM;
    tmp->activeUserKey = in->active;
    tmp->userKeyCount = in->count;
    memset(tmp->userKeys, 0, sizeof tmp->userKeys);
    for (uint32_t i = 0; i < in->count; ++i)
        tmp->userKeys[i] = in->keys[i];
    int rc = commit_db(c, tmp);
    if (!rc) {
        out->value = 1;
    }
    return rc;
}

static int handle_1002(struct fl_companion *c,
                       const struct fl_co_persisted_status_in *in,
                       struct fl_co_host_status_out *out) {
    if (in->userKey.userId < 0 || in->userKey.subProfileId < 0)
        return -EINVAL;
    memset(out, 0, sizeof *out);
    uint32_t count = 0;
    for (unsigned i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        struct fl_co_companion_record *r = &c->store.db->companions[i];
        if (!r->present || r->pending)
            continue;
        if (r->status.hostUserId != in->userKey.userId ||
            r->hostSubProfileId != in->userKey.subProfileId)
            continue;
        if (count >= FL_CO_MAX_COMPANIONS)
            break;
        out->items[count++] = r->status;
    }
    out->count = count;
    return 0;
}

static int handle_2000(struct fl_companion *c,
                       const struct fl_co_persisted_status_in *in,
                       struct fl_co_binding_status_out *out) {
    if (in->userKey.userId < 0 || in->userKey.subProfileId < 0)
        return -EINVAL;
    memset(out, 0, sizeof *out);
    uint64_t now = provider_now(c);
    uint32_t count = 0;
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *b = &c->store.db->bindings[i];
        if (!b->present || b->pending)
            continue;
        if (b->companionUserKey.userId != in->userKey.userId ||
            b->companionUserKey.subProfileId != in->userKey.subProfileId)
            continue;
        if (count >= FL_CO_MAX_BINDINGS)
            break;
        struct fl_co_binding_status *s = &out->items[count++];
        memset(s, 0, sizeof *s);
        s->bindingId = (int32_t)b->bindingId;
        s->companionUserKey = b->companionUserKey;
        s->hostDeviceKey = b->hostDeviceKey;
        int valid = b->isTokenValid && b->token.state == FL_CO_TOKEN_ACTIVE &&
                    now >= b->token.issuedAt &&
                    now - b->token.issuedAt <= b->token.validity;
        s->isTokenValid = valid ? 1 : 0;
    }
    out->count = count;
    return 0;
}

static int handle_cancel_add_companion(struct fl_companion *c,
                                       const struct fl_co_cancel_in *in,
                                       struct fl_co_placeholder_out *out) {
    struct host_session *hs = find_host_req(c, in->requestId);
    if (!hs || (hs->phase != HP_OFFER && hs->phase != HP_ADD_REQ))
        return -ENOENT;
    clear_host(hs);
    memset(out, 0, sizeof *out);
    out->value = 1;
    return 0;
}

static int handle_cancel_add_binding(struct fl_companion *c,
                                     const struct fl_co_cancel_in *in,
                                     struct fl_co_placeholder_out *out) {
    struct comp_session *cs = find_comp_req(c, in->requestId);
    if (!cs || (cs->phase != CP_OFFER && cs->phase != CP_BINDING))
        return -ENOENT;
    int rc = 0;
    if (cs->phase == CP_BINDING)
        rc = rollback_pending_pair_by_binding(c, cs->binding_id);
    if (!rc) {
        clear_comp(cs);
        memset(out, 0, sizeof *out);
        out->value = 1;
    }
    return rc;
}

static int handle_placeholder(const void *in, struct fl_co_placeholder_out *out) {
    if (!in || !out)
        return -EINVAL;
    memset(out, 0, sizeof *out);
    out->value = 1;
    return 0;
}

static int command_sizes(uint32_t command, size_t *in_size, size_t *out_size) {
    switch (command) {
    case 1: case 5000:
        *in_size = 1; *out_size = 1; return 1;
    case 3:
        *in_size = sizeof(struct fl_co_sync_user_keys_in);
        *out_size = 1; return 1;
    case 1002:
        *in_size = sizeof(struct fl_co_persisted_status_in);
        *out_size = sizeof(struct fl_co_host_status_out); return 1;
    case 2000:
        *in_size = sizeof(struct fl_co_persisted_status_in);
        *out_size = sizeof(struct fl_co_binding_status_out); return 1;
    case 5001:
        *in_size = 1; *out_size = 1036; return 1;
    case 5011:
        *in_size = sizeof(struct fl_co_5011_in);
        *out_size = sizeof(struct fl_co_5011_out); return 1;
    case 1003:
        *in_size = sizeof(struct fl_co_1003_in);
        *out_size = sizeof(struct fl_co_1003_out); return 1;
    case 1004:
        *in_size = sizeof(struct fl_co_1004_in);
        *out_size = sizeof(struct fl_co_check_out); return 1;
    case 1006:
        *in_size = sizeof(struct fl_co_1006_in);
        *out_size = sizeof(struct fl_co_1006_out); return 1;
    case 1007:
        *in_size = sizeof(struct fl_co_1007_in);
        *out_size = sizeof(struct fl_co_1007_out); return 1;
    case 1008:
        *in_size = sizeof(struct fl_co_1008_in);
        *out_size = sizeof(struct fl_co_1008_out); return 1;
    case 1009: case 1014: case 2005: case 2008:
        *in_size = sizeof(struct fl_co_cancel_in);
        *out_size = sizeof(struct fl_co_placeholder_out); return 1;
    case 1011:
        *in_size = sizeof(struct fl_co_1011_in);
        *out_size = sizeof(struct fl_co_message_out); return 1;
    case 1012:
        *in_size = sizeof(struct fl_co_1012_in);
        *out_size = sizeof(struct fl_co_message_out); return 1;
    case 1013:
        *in_size = sizeof(struct fl_co_1012_in);
        *out_size = sizeof(struct fl_co_1013_out); return 1;
    case 1015:
        *in_size = sizeof(struct fl_co_1015_in);
        *out_size = sizeof(struct fl_co_message_out); return 1;
    case 1016:
        *in_size = sizeof(struct fl_co_1016_in);
        *out_size = sizeof(struct fl_co_message_out); return 1;
    case 2001:
        *in_size = sizeof(struct fl_co_2001_in);
        *out_size = sizeof(struct fl_co_message_out); return 1;
    case 2002:
        *in_size = sizeof(struct fl_co_2002_in);
        *out_size = sizeof(struct fl_co_2002_out); return 1;
    case 2003:
        *in_size = sizeof(struct fl_co_2003_in);
        *out_size = sizeof(struct fl_co_2003_out); return 1;
    case 2004:
        *in_size = sizeof(struct fl_co_2004_in);
        *out_size = sizeof(struct fl_co_atl_esl); return 1;
    case 2006:
        *in_size = sizeof(struct fl_co_2006_in);
        *out_size = sizeof(struct fl_co_message_out); return 1;
    case 2007:
        *in_size = sizeof(struct fl_co_1012_in);
        *out_size = sizeof(struct fl_co_2007_out); return 1;
    case 2009:
        *in_size = sizeof(struct fl_co_2009_in);
        *out_size = sizeof(struct fl_co_message_out); return 1;
    default:
        return 0;
    }
}

static int run_command(struct fl_companion *c, uint32_t command,
                       const uint8_t *in, uint8_t *out) {
    switch (command) {
    case 1: case 5000:
        return handle_placeholder(in, (struct fl_co_placeholder_out *)out);
    case 3:
        return handle_sync_user_keys(c,
                                     (const struct fl_co_sync_user_keys_in *)in,
                                     (struct fl_co_placeholder_out *)out);
    case 1002:
        return handle_1002(c, (const struct fl_co_persisted_status_in *)in,
                           (struct fl_co_host_status_out *)out);
    case 2000:
        return handle_2000(c, (const struct fl_co_persisted_status_in *)in,
                           (struct fl_co_binding_status_out *)out);
    case 1003:
        return handle_1003(c, (const struct fl_co_1003_in *)in,
                           (struct fl_co_1003_out *)out);
    case 1004:
        return handle_1004(c, (const struct fl_co_1004_in *)in,
                           (struct fl_co_check_out *)out);
    case 1006:
        return handle_1006(c, (const struct fl_co_1006_in *)in,
                           (struct fl_co_1006_out *)out);
    case 1007:
        return handle_1007(c, (const struct fl_co_1007_in *)in,
                           (struct fl_co_1007_out *)out);
    case 1008:
        return handle_1008(c, (const struct fl_co_1008_in *)in,
                           (struct fl_co_1008_out *)out);
    case 1009:
        return handle_cancel_add_companion(c, (const struct fl_co_cancel_in *)in,
                                           (struct fl_co_placeholder_out *)out);
    case 1011:
        return handle_1011(c, (const struct fl_co_1011_in *)in,
                           (struct fl_co_message_out *)out);
    case 1012:
        return handle_1012(c, (const struct fl_co_1012_in *)in,
                           (struct fl_co_message_out *)out);
    case 1013:
        return handle_1013(c, (const struct fl_co_1012_in *)in,
                           (struct fl_co_1013_out *)out);
    case 1014:
        return handle_1014(c, (const struct fl_co_cancel_in *)in,
                           (struct fl_co_placeholder_out *)out);
    case 1015:
        return handle_1015(c, (const struct fl_co_1015_in *)in,
                           (struct fl_co_message_out *)out);
    case 1016:
        return handle_1016(c, (const struct fl_co_1016_in *)in,
                           (struct fl_co_message_out *)out);
    case 2001:
        return handle_2001(c, (const struct fl_co_2001_in *)in,
                           (struct fl_co_message_out *)out);
    case 2002:
        return handle_2002(c, (const struct fl_co_2002_in *)in,
                           (struct fl_co_2002_out *)out);
    case 2003:
        return handle_2003(c, (const struct fl_co_2003_in *)in,
                           (struct fl_co_2003_out *)out);
    case 2004:
        return handle_2004(c, (const struct fl_co_2004_in *)in,
                           (struct fl_co_atl_esl *)out);
    case 2005:
        return handle_cancel_add_binding(c, (const struct fl_co_cancel_in *)in,
                                         (struct fl_co_placeholder_out *)out);
    case 2006:
        return handle_2006(c, (const struct fl_co_2006_in *)in,
                           (struct fl_co_message_out *)out);
    case 2007:
        return handle_2007(c, (const struct fl_co_1012_in *)in,
                           (struct fl_co_2007_out *)out);
    case 2008:
        return handle_2008(c, (const struct fl_co_cancel_in *)in,
                           (struct fl_co_placeholder_out *)out);
    case 2009:
        return handle_2009(c, (const struct fl_co_2009_in *)in,
                           (struct fl_co_message_out *)out);
    default:
        return -ENOSYS;
    }
}

int fl_companion_init(struct fl_companion **out,
                      const struct fl_companion_provider *provider) {
    if (!out || !provider)
        return -EINVAL;
    *out = NULL;
    struct fl_companion *c = calloc(1, sizeof *c);
    if (!c)
        return -ENOMEM;
    memcpy(&c->provider, provider, sizeof c->provider);
    atomic_flag_clear(&c->lock);
    int rc = fl_co_store_open(&c->store, &c->provider);
    if (rc) {
        fl_co_wipe(c, sizeof *c);
        free(c);
        return rc;
    }
    c->ready = 1;
    *out = c;
    return 0;
}

void fl_companion_close(struct fl_companion *companion) {
    if (!companion)
        return;
    lock(companion);
    companion->ready = 0;
    for (unsigned i = 0; i < FL_CO_HOST_SESSIONS; ++i)
        clear_host(&companion->host[i]);
    for (unsigned i = 0; i < FL_CO_COMP_SESSIONS; ++i)
        clear_comp(&companion->comp[i]);
    fl_co_store_close(&companion->store);
    unlock(companion);
    fl_co_wipe(companion, sizeof *companion);
    free(companion);
}

TEEC_Result fl_companion_dispatch(struct fl_companion *companion,
                                   uint32_t command, TEEC_Operation *op) {
    if (!companion || !op || !companion->ready)
        return TEEC_ERROR_BAD_STATE;
    struct fl_co_common_output *common_out = NULL;
    TEEC_Result result = TEEC_SUCCESS;
    if (op->paramTypes != 0x6565)
        return TEEC_ERROR_BAD_PARAMETERS;
    TEEC_TempMemoryReference p0 = op->params[0].tmpref;
    TEEC_TempMemoryReference p1 = op->params[1].tmpref;
    TEEC_TempMemoryReference p2 = op->params[2].tmpref;
    TEEC_TempMemoryReference p3 = op->params[3].tmpref;
    if (p2.size != sizeof(struct fl_co_common_input) || !p2.buffer ||
        p3.size != sizeof(struct fl_co_common_output) || !p3.buffer)
        return TEEC_ERROR_BAD_PARAMETERS;
    const struct fl_co_common_input *common_in = p2.buffer;
    common_out = p3.buffer;
    memset(common_out, 0, sizeof *common_out);
    if (common_in->pad || common_in->traceEnabled > 1) {
        common_out->result = (int32_t)TEEC_ERROR_BAD_PARAMETERS;
        common_out->hasFatalError = 1;
        return TEEC_ERROR_BAD_PARAMETERS;
    }
    size_t in_size = 0, out_size = 0;
    if (!command_sizes(command, &in_size, &out_size)) {
        common_out->result = (int32_t)TEEC_ERROR_NOT_SUPPORTED;
        common_out->hasFatalError = 1;
        return TEEC_ERROR_NOT_SUPPORTED;
    }
    if (p0.size != in_size || !p0.buffer || p1.size != out_size || !p1.buffer) {
        common_out->result = (int32_t)TEEC_ERROR_BAD_PARAMETERS;
        common_out->hasFatalError = 1;
        return TEEC_ERROR_BAD_PARAMETERS;
    }
    memset(p1.buffer, 0, out_size);
    if (command == 5001 || command == 5011) {
        common_out->result = (int32_t)TEEC_ERROR_NOT_SUPPORTED;
        common_out->hasFatalError = 1;
        return TEEC_ERROR_NOT_SUPPORTED;
    }
    lock(companion);
    int rc = run_command(companion, command, p0.buffer, p1.buffer);
    unlock(companion);
    result = map_error(rc);
    common_out->result = (int32_t)result;
    common_out->hasFatalError = result != TEEC_SUCCESS ? 1 : 0;
    return result;
}

int fl_companion_identity_public(struct fl_companion *companion, int role,
                                 uint8_t public_key[65]) {
    if (!companion || !companion->ready || !public_key)
        return -EINVAL;
    if (role != FL_CO_ROLE_HOST && role != FL_CO_ROLE_COMPANION)
        return -EINVAL;
    lock(companion);
    if (role == FL_CO_ROLE_HOST)
        memcpy(public_key, companion->store.identity.hostPub, 65);
    else
        memcpy(public_key, companion->store.identity.devicePub, 65);
    unlock(companion);
    return 0;
}

TEEC_Result fl_companion_unbind_binding(struct fl_companion *companion,
                                        uint32_t binding_id) {
    if (!companion || !companion->ready || !binding_id)
        return TEEC_ERROR_BAD_STATE;
    lock(companion);
    struct fl_co_binding_record *binding =
        find_binding(companion->store.db, binding_id, 1);
    if (!binding) {
        unlock(companion);
        return TEEC_ERROR_ITEM_NOT_FOUND;
    }
    struct fl_co_db *tmp = fl_co_db_clone(companion->store.db);
    if (!tmp) {
        unlock(companion);
        return TEEC_ERROR_OUT_OF_MEMORY;
    }
    for (unsigned i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        struct fl_co_companion_record *r = &tmp->companions[i];
        if (r->present && r->bindingId == binding_id)
            fl_co_wipe(r, sizeof *r);
    }
    for (unsigned i = 0; i < FL_CO_MAX_BINDINGS; ++i) {
        struct fl_co_binding_record *b = &tmp->bindings[i];
        if (b->present && b->bindingId == binding_id) {
            fl_co_wipe(b, sizeof *b);
            break;
        }
    }
    recompute_refcounts(tmp);
    int rc = commit_db(companion, tmp);
    if (!rc) {
        for (unsigned i = 0; i < FL_CO_HOST_SESSIONS; ++i)
            if (companion->host[i].used &&
                companion->host[i].binding_id == binding_id)
                clear_host(&companion->host[i]);
        for (unsigned i = 0; i < FL_CO_COMP_SESSIONS; ++i)
            if (companion->comp[i].used &&
                companion->comp[i].binding_id == binding_id)
                clear_comp(&companion->comp[i]);
    }
    unlock(companion);
    return map_error(rc);
}

TEEC_Result fl_companion_remove_companion(struct fl_companion *companion,
                                          uint64_t template_id) {
    if (!companion || !companion->ready || !template_id)
        return TEEC_ERROR_BAD_STATE;
    lock(companion);
    struct fl_co_companion_record *found =
        find_companion(companion->store.db, template_id, 1);
    if (!found) {
        unlock(companion);
        return TEEC_ERROR_ITEM_NOT_FOUND;
    }
    uint32_t binding_id = found->bindingId;
    struct fl_co_db *tmp = fl_co_db_clone(companion->store.db);
    if (!tmp) {
        unlock(companion);
        return TEEC_ERROR_OUT_OF_MEMORY;
    }
    for (unsigned i = 0; i < FL_CO_MAX_COMPANIONS; ++i) {
        struct fl_co_companion_record *r = &tmp->companions[i];
        if (r->present && r->status.templateId == template_id)
            fl_co_wipe(r, sizeof *r);
    }
    recompute_refcounts(tmp);
    struct fl_co_binding_record *binding = find_binding(tmp, binding_id, 1);
    if (binding && binding->refcount == 0)
        fl_co_wipe(binding, sizeof *binding);
    int rc = commit_db(companion, tmp);
    if (!rc) {
        for (unsigned i = 0; i < FL_CO_HOST_SESSIONS; ++i)
            if (companion->host[i].used &&
                companion->host[i].template_id == template_id)
                clear_host(&companion->host[i]);
        if (!binding_id || !find_binding(companion->store.db, binding_id, 1)) {
            for (unsigned i = 0; i < FL_CO_COMP_SESSIONS; ++i)
                if (companion->comp[i].used &&
                    companion->comp[i].binding_id == binding_id)
                    clear_comp(&companion->comp[i]);
        }
    }
    unlock(companion);
    return map_error(rc);
}
