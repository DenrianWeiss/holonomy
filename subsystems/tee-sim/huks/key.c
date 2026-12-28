// SPDX-License-Identifier: GPL-2.0-only
#include "software.h"
#include "../store-wire.h"
#include <errno.h>

static uint32_t fl_hks_read32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static void fl_hks_write32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static const struct fl_huks_provider *fl_hks_active_provider;
static const struct fl_huks_provider fl_hks_default_provider;
static struct {
    bool ready;
    bool persistent;
    uint8_t seed[64];
    uint8_t wrapping_key[32];
} fl_hks_installation;

#ifdef __Fuchsia__
extern int store_issue_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                              void *data, size_t *size) __attribute__((weak));
extern int hub_tee_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                          void *data, size_t *size) __attribute__((weak));
#endif

static const struct fl_huks_provider *fl_hks_provider(void) {
    return fl_hks_active_provider ? fl_hks_active_provider : &fl_hks_default_provider;
}

void fl_huks_provider_install(const struct fl_huks_provider *provider) {
    fl_hks_clear(&fl_hks_installation, sizeof fl_hks_installation);
    fl_hks_active_provider = provider;
}

const struct fl_huks_provider *fl_huks_software_provider(void) {
    return &fl_hks_default_provider;
}

static int fl_hks_provider_random(void *out, size_t size) {
    const struct fl_huks_provider *provider = fl_hks_provider();
    return provider->random ? provider->random(provider->ctx, out, size) : fl_hks_random_bytes(out, size);
}

static int fl_hks_default_load(const void *id, size_t id_size, void *out, size_t *size) {
#ifdef __Fuchsia__
    if (store_issue_object)
        return store_issue_object(FL_STORE_OBJECT_LOAD, FL_STORE_DOMAIN_HUKS, id, id_size, out, size);
    if (hub_tee_object)
        return hub_tee_object(FL_STORE_OBJECT_LOAD, FL_STORE_DOMAIN_HUKS, id, id_size, out, size);
#endif
    (void)id;
    (void)id_size;
    (void)out;
    (void)size;
    return -ENOSYS;
}

static int fl_hks_default_create(const void *id, size_t id_size, const void *data, size_t size) {
#ifdef __Fuchsia__
    if (store_issue_object) {
        size_t length = size;
        return store_issue_object(FL_STORE_OBJECT_CREATE, FL_STORE_DOMAIN_HUKS,
                                  id, id_size, (void *)data, &length);
    }
    if (hub_tee_object) {
        size_t length = size;
        return hub_tee_object(FL_STORE_OBJECT_CREATE, FL_STORE_DOMAIN_HUKS,
                              id, id_size, (void *)data, &length);
    }
#endif
    (void)id;
    (void)id_size;
    (void)data;
    (void)size;
    return -ENOSYS;
}

static int fl_hks_load_root(void *out, size_t *size) {
    static const char id[] = "libflinux.software-huks-installation-root.v1";
    const struct fl_huks_provider *provider = fl_hks_provider();
    if (provider->load)
        return provider->load(provider->ctx, id, sizeof id - 1, out, size);
    return fl_hks_default_load(id, sizeof id - 1, out, size);
}

static int fl_hks_create_root(const void *data, size_t size) {
    static const char id[] = "libflinux.software-huks-installation-root.v1";
    const struct fl_huks_provider *provider = fl_hks_provider();
    if (provider->create)
        return provider->create(provider->ctx, id, sizeof id - 1, data, size);
    return fl_hks_default_create(id, sizeof id - 1, data, size);
}

static TEEC_Result fl_hks_root_init(void) {
    if (fl_hks_installation.ready)
        return TEEC_SUCCESS;
    uint8_t seed[64] = {0};
    const struct fl_huks_provider *provider = fl_hks_provider();
    if (!!provider->load != !!provider->create)
        return TEEC_ERROR_BAD_STATE;
    size_t size = sizeof seed;
    int rc = fl_hks_load_root(seed, &size);
    bool persistent = rc == 0;
    if (!rc && size != sizeof seed)
        rc = -EIO;
    if (rc == -EEXIST)
        rc = -EIO;
    if (rc == -ENOENT || ((rc == -ENOSYS || rc == -EINVAL) && !provider->load)) {
        memset(seed, 0, sizeof seed);
        if (fl_hks_provider_random(seed, sizeof seed)) {
            fl_hks_clear(seed, sizeof seed);
            return TEEC_ERROR_SECURITY;
        }
        size = sizeof seed;
        int create_rc = fl_hks_create_root(seed, sizeof seed);
        if (!create_rc) {
            persistent = true;
        } else if (create_rc == -EEXIST) {
            memset(seed, 0, sizeof seed);
            size = sizeof seed;
            rc = fl_hks_load_root(seed, &size);
            if (rc || size != sizeof seed) {
                fl_hks_clear(seed, sizeof seed);
                return TEEC_ERROR_BAD_STATE;
            }
            persistent = true;
        } else if (create_rc != -ENOSYS && create_rc != -EINVAL) {
            fl_hks_clear(seed, sizeof seed);
            return TEEC_ERROR_BAD_STATE;
        }
    } else if (rc) {
        fl_hks_clear(seed, sizeof seed);
        return TEEC_ERROR_BAD_STATE;
    }
    static const char label[] = "libflinux software HUKS key-blob wrapping root v1";
    if (fl_hks_hkdf_sha256(NULL, 0, seed, sizeof seed, label, sizeof label - 1,
                           fl_hks_installation.wrapping_key, 32)) {
        fl_hks_clear(seed, sizeof seed);
        return TEEC_ERROR_SECURITY;
    }
    memcpy(fl_hks_installation.seed, seed, sizeof seed);
    fl_hks_installation.persistent = persistent;
    fl_hks_installation.ready = true;
    fl_hks_clear(seed, sizeof seed);
    return TEEC_SUCCESS;
}

static int fl_hks_p256_generate_provider(uint8_t private_key[32], uint8_t public_key[65]) {
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        if (fl_hks_provider_random(private_key, 32))
            return -1;
        if (!fl_hks_p256_public(private_key, public_key))
            return 0;
    }
    fl_hks_clear(private_key, 32);
    fl_hks_clear(public_key, 65);
    return -1;
}

static TEEC_Result fl_hks_seal(const struct fl_hks_key *key, TEEC_TempMemoryReference *out) {
    if (!key || !out || key->material_size > FL_HKS_MAX_MATERIAL ||
        key->alias_size > FL_HKS_MAX_ALIAS || key->alias_size > sizeof key->alias ||
        key->material_size > sizeof key->material)
        return TEEC_ERROR_BAD_PARAMETERS;
    TEEC_Result rc = fl_hks_root_init();
    if (rc)
        return rc;
    size_t plain_size = FL_HKS_PLAIN_HEADER + key->material_size;
    size_t needed = FL_HKS_PARAM_HEADER + FL_HKS_KEY_HEADER + plain_size;
    if (needed > UINT32_MAX || needed > FL_HKS_SEALED_MAX)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (out->size < needed) {
        out->size = (uint32_t)needed;
        return TEEC_ERROR_SHORT_BUFFER;
    }
    if (!out->buffer && needed)
        return TEEC_ERROR_BAD_PARAMETERS;
    // HksService reads HKS_TAG_KEY_VERSION before forwarding the key to
    // the provider. The bytes parameter contains only the authenticated
    // local envelope. Do not serialize host pointers or plaintext metadata.
    uint8_t file[FL_HKS_SEALED_MAX] = {0};
    fl_hks_write32(file, (uint32_t)needed);
    fl_hks_write32(file + 4, 2);
    fl_hks_write32(file + 8, FL_HKS_TAG_KEY_VERSION);
    fl_hks_write32(file + 16, 3);
    fl_hks_write32(file + 32, FL_HKS_TAG_KEY);
    fl_hks_write32(file + 40, (uint32_t)needed - FL_HKS_PARAM_HEADER);
    uint8_t *blob = file + FL_HKS_PARAM_HEADER;
    uint8_t *plain = blob + FL_HKS_KEY_HEADER;
    fl_hks_write32(blob, 0x4b484c46u);
    fl_hks_write32(blob + 4, 1);
    fl_hks_write32(blob + 8, (uint32_t)plain_size);
    fl_hks_write32(plain, key->algorithm);
    fl_hks_write32(plain + 4, key->purpose);
    fl_hks_write32(plain + 8, key->key_size);
    fl_hks_write32(plain + 12, key->digest);
    fl_hks_write32(plain + 16, key->padding);
    fl_hks_write32(plain + 20, key->mode);
    fl_hks_write32(plain + 24, key->flags);
    fl_hks_write32(plain + 28, key->auth_required);
    fl_hks_write32(plain + 32, key->public_only);
    fl_hks_write32(plain + 36, key->alias_size);
    fl_hks_write32(plain + 40, key->material_size);
    memcpy(plain + 48, key->alias, key->alias_size);
    memcpy(plain + 112, key->public_key, sizeof key->public_key);
    memcpy(plain + FL_HKS_PLAIN_HEADER, key->material, key->material_size);
    if (fl_hks_provider_random(blob + 12, 12) ||
        fl_hks_gcm_encrypt(fl_hks_installation.wrapping_key, 32, blob + 12, 12,
                           blob, 12, plain, plain_size, blob + 24)) {
        fl_hks_clear(file, sizeof file);
        return TEEC_ERROR_SECURITY;
    }
    rc = fl_hks_output(out, file, needed);
    fl_hks_clear(file, sizeof file);
    return rc;
}

// Accept the previous local format for migration. Only the two fixed
// descriptors are allowed. A client may fix up the bytes pointer in place,
// so derive the payload offset from the layout and never follow that pointer.
static bool fl_hks_key_file(const struct fl_hks_blob *blob) {
    if (!blob || !blob->data || blob->size < FL_HKS_KEY_HEADER + FL_HKS_PLAIN_HEADER ||
        blob->size > FL_HKS_SEALED_MAX)
        return false;
    const uint8_t *p = blob->data;
    if (fl_hks_read32(p) == 0x4b484c46u)
        return true;
    return blob->size >= FL_HKS_PARAM_HEADER + FL_HKS_KEY_HEADER + FL_HKS_PLAIN_HEADER &&
           fl_hks_read32(p) == blob->size && fl_hks_read32(p + 4) == 2 &&
           fl_hks_read32(p + 8) == FL_HKS_TAG_KEY_VERSION && fl_hks_read32(p + 16) == 3 &&
           fl_hks_read32(p + 32) == FL_HKS_TAG_KEY &&
           fl_hks_read32(p + 40) == blob->size - FL_HKS_PARAM_HEADER;
}

static TEEC_Result fl_hks_open(const struct fl_hks_blob *blob, struct fl_hks_key *key) {
    if (!key || !fl_hks_key_file(blob))
        return TEEC_ERROR_BAD_PARAMETERS;
    TEEC_Result rc = fl_hks_root_init();
    if (rc)
        return rc;
    size_t offset = fl_hks_read32(blob->data) == blob->size ? FL_HKS_PARAM_HEADER : 0;
    const uint8_t *wire = blob->data + offset;
    if (fl_hks_read32(wire) != 0x4b484c46u || fl_hks_read32(wire + 4) != 1)
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t plain_size = fl_hks_read32(wire + 8);
    if (plain_size < FL_HKS_PLAIN_HEADER ||
        plain_size > FL_HKS_PLAIN_HEADER + FL_HKS_MAX_MATERIAL ||
        plain_size != blob->size - offset - FL_HKS_KEY_HEADER)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint8_t *plain = malloc(plain_size);
    if (!plain)
        return TEEC_ERROR_OUT_OF_MEMORY;
    memcpy(plain, wire + FL_HKS_KEY_HEADER, plain_size);
    if (fl_hks_gcm_decrypt(fl_hks_installation.wrapping_key, 32, wire + 12, 12,
                           wire, 12, plain, plain_size, wire + 24)) {
        fl_hks_clear(plain, plain_size);
        free(plain);
        return TEEC_ERROR_SECURITY;
    }
    struct fl_hks_key decoded = {0};
    decoded.algorithm = fl_hks_read32(plain);
    decoded.purpose = fl_hks_read32(plain + 4);
    decoded.key_size = fl_hks_read32(plain + 8);
    decoded.digest = fl_hks_read32(plain + 12);
    decoded.padding = fl_hks_read32(plain + 16);
    decoded.mode = fl_hks_read32(plain + 20);
    decoded.flags = fl_hks_read32(plain + 24);
    decoded.auth_required = fl_hks_read32(plain + 28);
    decoded.public_only = fl_hks_read32(plain + 32);
    decoded.alias_size = fl_hks_read32(plain + 36);
    decoded.material_size = fl_hks_read32(plain + 40);
    decoded.allow_wrap = (decoded.flags & 1) != 0;
    bool valid = decoded.alias_size <= FL_HKS_MAX_ALIAS &&
                 decoded.material_size <= FL_HKS_MAX_MATERIAL &&
                 decoded.material_size == plain_size - FL_HKS_PLAIN_HEADER &&
                 fl_hks_read32(plain + 28) <= 1 && fl_hks_read32(plain + 32) <= 1 &&
                 (decoded.flags & ~1u) == 0 &&
                 decoded.purpose && !(decoded.purpose & ~0x1ffu);
    if (valid) {
        memcpy(decoded.alias, plain + 48, decoded.alias_size);
        memcpy(decoded.public_key, plain + 112, sizeof decoded.public_key);
        memcpy(decoded.material, plain + FL_HKS_PLAIN_HEADER, decoded.material_size);
    }
    if (valid && decoded.algorithm == FL_HKS_ALG_ECC) {
        valid = decoded.key_size == 256 && decoded.digest == FL_HKS_DIGEST_SHA256 &&
                decoded.public_key[0] == 4 &&
                decoded.material_size == (decoded.public_only ? 0 : 32);
        if (valid && !decoded.public_only) {
            uint8_t public_key[65];
            valid = !fl_hks_p256_public(decoded.material, public_key) &&
                    !memcmp(public_key, decoded.public_key, sizeof public_key);
            fl_hks_clear(public_key, sizeof public_key);
        } else if (valid) {
            uint8_t scalar[32] = {0}, shared[32];
            scalar[31] = 1;
            valid = !fl_hks_p256_ecdh(scalar, decoded.public_key, 65, shared);
            fl_hks_clear(shared, sizeof shared);
        }
    } else if (valid && (decoded.algorithm == FL_HKS_ALG_AES ||
                         decoded.algorithm == FL_HKS_ALG_HMAC ||
                         decoded.algorithm == FL_HKS_ALG_HKDF)) {
        valid = !decoded.public_only && decoded.material_size &&
                decoded.key_size == decoded.material_size * 8;
        if (decoded.algorithm == FL_HKS_ALG_AES)
            valid = valid && (decoded.material_size == 16 || decoded.material_size == 24 ||
                              decoded.material_size == 32) &&
                    ((decoded.mode == FL_HKS_MODE_GCM && decoded.padding == FL_HKS_PADDING_NONE) ||
                     (decoded.mode == FL_HKS_MODE_CBC &&
                      (decoded.padding == FL_HKS_PADDING_NONE ||
                       decoded.padding == FL_HKS_PADDING_PKCS7 ||
                       decoded.padding == FL_HKS_PADDING_PKCS5)));
        else
            valid = valid && decoded.digest == FL_HKS_DIGEST_SHA256 &&
                    decoded.mode == 0 && decoded.padding == 0 &&
                    decoded.key_size >= 128;
    } else if (valid && decoded.algorithm == FL_HKS_ALG_RSA) {
        uint32_t purpose = decoded.purpose;
        valid = (decoded.mode == 0 || decoded.mode == FL_HKS_MODE_ECB) &&
                fl_hks_rsa_material_check(decoded.material, decoded.material_size,
                                          decoded.key_size, decoded.public_only) == 0 &&
                (decoded.digest == FL_HKS_DIGEST_NONE || decoded.digest == FL_HKS_DIGEST_SHA256) &&
                !(purpose & ~(FL_HKS_PURPOSE_ENCRYPT | FL_HKS_PURPOSE_DECRYPT |
                              FL_HKS_PURPOSE_SIGN | FL_HKS_PURPOSE_VERIFY)) &&
                (decoded.padding == FL_HKS_PADDING_NONE ||
                 decoded.padding == FL_HKS_PADDING_OAEP ||
                 decoded.padding == FL_HKS_PADDING_PKCS1_V1_5 ||
                 decoded.padding == FL_HKS_PADDING_PSS) &&
                (!(purpose & (FL_HKS_PURPOSE_ENCRYPT | FL_HKS_PURPOSE_DECRYPT)) ||
                 decoded.padding != FL_HKS_PADDING_PSS) &&
                (!(purpose & (FL_HKS_PURPOSE_SIGN | FL_HKS_PURPOSE_VERIFY)) ||
                 (decoded.padding != FL_HKS_PADDING_NONE &&
                  decoded.padding != FL_HKS_PADDING_OAEP &&
                  decoded.digest == FL_HKS_DIGEST_SHA256)) &&
                (decoded.padding != FL_HKS_PADDING_OAEP ||
                 decoded.digest == FL_HKS_DIGEST_SHA256);
    } else {
        valid = false;
    }
    if (valid)
        *key = decoded;
    fl_hks_clear(&decoded, sizeof decoded);
    fl_hks_clear(plain, plain_size);
    free(plain);
    return valid ? TEEC_SUCCESS : TEEC_ERROR_BAD_PARAMETERS;
}

static TEEC_Result fl_hks_envelope_seal(uint32_t magic, const void *aad, size_t aad_size,
                                        const void *plain, size_t plain_size,
                                        TEEC_TempMemoryReference *out) {
    if (!out || (!aad && aad_size) || (!plain && plain_size))
        return TEEC_ERROR_BAD_PARAMETERS;
    TEEC_Result rc = fl_hks_root_init();
    if (rc)
        return rc;
    if (plain_size > FL_SERVICE_MAX_BYTES - FL_HKS_WRAP_HEADER)
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t needed = FL_HKS_WRAP_HEADER + plain_size;
    if (out->size < needed) {
        out->size = (uint32_t)needed;
        return TEEC_ERROR_SHORT_BUFFER;
    }
    if (!out->buffer && needed)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint8_t *wire = malloc(needed);
    if (!wire)
        return TEEC_ERROR_OUT_OF_MEMORY;
    fl_hks_write32(wire, magic);
    fl_hks_write32(wire + 4, 1);
    if (plain_size)
        memcpy(wire + FL_HKS_WRAP_HEADER, plain, plain_size);
    if (fl_hks_provider_random(wire + 8, 12) ||
        fl_hks_gcm_encrypt(fl_hks_installation.wrapping_key, 32, wire + 8, 12, aad, aad_size,
                           wire + FL_HKS_WRAP_HEADER, plain_size, wire + 20))
        rc = TEEC_ERROR_SECURITY;
    else
        rc = fl_hks_output(out, wire, needed);
    fl_hks_clear(wire, needed);
    free(wire);
    return rc;
}

static TEEC_Result fl_hks_envelope_open(uint32_t magic, const void *aad, size_t aad_size,
                                        const struct fl_hks_blob *wrapped,
                                        uint8_t **plain, size_t *plain_size) {
    *plain = NULL;
    *plain_size = 0;
    TEEC_Result rc = fl_hks_root_init();
    if (rc)
        return rc;
    if (!wrapped || wrapped->size < FL_HKS_WRAP_HEADER || !wrapped->data ||
        fl_hks_read32(wrapped->data) != magic || fl_hks_read32(wrapped->data + 4) != 1)
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t size = wrapped->size - FL_HKS_WRAP_HEADER;
    uint8_t *buffer = malloc(size ? size : 1);
    if (!buffer)
        return TEEC_ERROR_OUT_OF_MEMORY;
    if (size)
        memcpy(buffer, wrapped->data + FL_HKS_WRAP_HEADER, size);
    if (fl_hks_gcm_decrypt(fl_hks_installation.wrapping_key, 32, wrapped->data + 8, 12,
                           aad, aad_size, buffer, size, wrapped->data + 20)) {
        fl_hks_clear(buffer, size);
        free(buffer);
        return TEEC_ERROR_SECURITY;
    }
    *plain = buffer;
    *plain_size = size;
    return TEEC_SUCCESS;
}
