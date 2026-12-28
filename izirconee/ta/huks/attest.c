// SPDX-License-Identifier: GPL-2.0-only
#include "software.h"

struct fl_hks_der {
    uint8_t *data;
    size_t capacity, size;
    bool failed;
};

static void fl_hks_der_bytes(struct fl_hks_der *der, const void *data, size_t size) {
    if (der->failed || size > der->capacity - der->size) {
        der->failed = true;
        return;
    }
    if (size)
        memcpy(der->data + der->size, data, size);
    der->size += size;
}

static size_t fl_hks_der_length(uint8_t *out, size_t size) {
    if (size < 128) {
        out[0] = (uint8_t)size;
        return 1;
    }
    if (size <= UINT8_MAX) {
        out[0] = 0x81;
        out[1] = (uint8_t)size;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (uint8_t)(size >> 8);
    out[2] = (uint8_t)size;
    return 3;
}

static void fl_hks_der_tlv(struct fl_hks_der *der, uint8_t tag, const void *content, size_t size) {
    uint8_t length[3];
    size_t length_size = fl_hks_der_length(length, size);
    uint8_t first = tag;
    fl_hks_der_bytes(der, &first, 1);
    fl_hks_der_bytes(der, length, length_size);
    fl_hks_der_bytes(der, content, size);
}

static size_t fl_hks_der_wrap(uint8_t tag, const void *content, size_t size,
                              uint8_t *out, size_t capacity) {
    struct fl_hks_der der = {out, capacity, 0, false};
    fl_hks_der_tlv(&der, tag, content, size);
    return der.failed ? 0 : der.size;
}

static size_t fl_hks_der_name(const char *common_name, uint8_t *out, size_t capacity) {
    static const uint8_t oid[] = {0x55, 0x04, 0x03};
    uint8_t inner[128], attribute[160], set[176];
    struct fl_hks_der der = {inner, sizeof inner, 0, false};
    fl_hks_der_tlv(&der, 0x06, oid, sizeof oid);
    fl_hks_der_tlv(&der, 0x0c, common_name, strlen(common_name));
    size_t size = fl_hks_der_wrap(0x30, der.data, der.size, attribute, sizeof attribute);
    if (!size || der.failed)
        return 0;
    size = fl_hks_der_wrap(0x31, attribute, size, set, sizeof set);
    return size ? fl_hks_der_wrap(0x30, set, size, out, capacity) : 0;
}

static size_t fl_hks_der_signature_algorithm(uint8_t *out, size_t capacity) {
    static const uint8_t oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
    struct fl_hks_der der = {out, capacity, 0, false};
    uint8_t encoded[16];
    struct fl_hks_der body = {encoded, sizeof encoded, 0, false};
    fl_hks_der_tlv(&body, 0x06, oid, sizeof oid);
    fl_hks_der_tlv(&der, 0x30, encoded, body.size);
    return der.failed || body.failed ? 0 : der.size;
}

static size_t fl_hks_der_spki(const uint8_t public_key[65], uint8_t *out, size_t capacity) {
    static const uint8_t ec_oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
    static const uint8_t curve_oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
    uint8_t algorithm_body[40], algorithm[48], bits[66], body[160];
    struct fl_hks_der der = {algorithm_body, sizeof algorithm_body, 0, false};
    fl_hks_der_tlv(&der, 0x06, ec_oid, sizeof ec_oid);
    fl_hks_der_tlv(&der, 0x06, curve_oid, sizeof curve_oid);
    size_t algorithm_size = fl_hks_der_wrap(0x30, der.data, der.size, algorithm, sizeof algorithm);
    if (!algorithm_size || der.failed)
        return 0;
    bits[0] = 0;
    memcpy(bits + 1, public_key, 65);
    struct fl_hks_der body_der = {body, sizeof body, 0, false};
    fl_hks_der_bytes(&body_der, algorithm, algorithm_size);
    fl_hks_der_tlv(&body_der, 0x03, bits, sizeof bits);
    return fl_hks_der_wrap(0x30, body, body_der.size, out, capacity);
}

static size_t fl_hks_der_extension(const uint8_t *oid, size_t oid_size, bool critical,
                                   const void *value, size_t value_size,
                                   uint8_t *out, size_t capacity) {
    uint8_t body[1200];
    struct fl_hks_der der = {body, sizeof body, 0, false};
    fl_hks_der_tlv(&der, 0x06, oid, oid_size);
    if (critical) {
        const uint8_t yes = 0xff;
        fl_hks_der_tlv(&der, 0x01, &yes, 1);
    }
    fl_hks_der_tlv(&der, 0x04, value, value_size);
    return der.failed ? 0 : fl_hks_der_wrap(0x30, body, der.size, out, capacity);
}

static size_t fl_hks_der_extensions(bool root, const struct fl_hks_blob *challenge,
                                    uint8_t *out, size_t capacity) {
    static const uint8_t basic_oid[] = {0x55, 0x1d, 0x13};
    static const uint8_t usage_oid[] = {0x55, 0x1d, 0x0f};
    static const uint8_t software_oid[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbb, 0x58, 0x01, 0x01};
    static const uint8_t challenge_oid[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbb, 0x58, 0x01, 0x02};
    static const char marker[] = "libflinux-independent-software-installation-root";
    uint8_t body[1400];
    struct fl_hks_der der = {body, sizeof body, 0, false};
    uint8_t encoded[1200], basic[8], usage[8];
    uint8_t basic_content[3] = {0x01, 0x01, 0xff};
    size_t basic_size = fl_hks_der_wrap(0x30, basic_content, root ? 3 : 0, basic, sizeof basic);
    size_t size = fl_hks_der_extension(basic_oid, sizeof basic_oid, true,
                                       basic, basic_size, encoded, sizeof encoded);
    if (!size)
        return 0;
    fl_hks_der_bytes(&der, encoded, size);
    uint8_t usage_content[2] = {root ? 2 : 7, root ? 0x04 : 0x80};
    size_t usage_size = fl_hks_der_wrap(0x03, usage_content, 2, usage, sizeof usage);
    size = fl_hks_der_extension(usage_oid, sizeof usage_oid, true,
                                usage, usage_size, encoded, sizeof encoded);
    if (!size)
        return 0;
    fl_hks_der_bytes(&der, encoded, size);
    if (root) {
        uint8_t text[80];
        size_t text_size = fl_hks_der_wrap(0x0c, marker, sizeof marker - 1, text, sizeof text);
        size = fl_hks_der_extension(software_oid, sizeof software_oid, false,
                                    text, text_size, encoded, sizeof encoded);
    } else if (challenge && challenge->size) {
        uint8_t value[1100];
        size_t value_size = fl_hks_der_wrap(0x04, challenge->data, challenge->size,
                                            value, sizeof value);
        size = fl_hks_der_extension(challenge_oid, sizeof challenge_oid, false,
                                    value, value_size, encoded, sizeof encoded);
    }
    if (!size)
        return 0;
    fl_hks_der_bytes(&der, encoded, size);
    uint8_t sequence[1400];
    size = fl_hks_der_wrap(0x30, body, der.size, sequence, sizeof sequence);
    if (!size || der.failed)
        return 0;
    return fl_hks_der_wrap(0xa3, sequence, size, out, capacity);
}

static size_t fl_hks_der_certificate(const char *issuer, const char *subject,
                                     const uint8_t public_key[65], bool root,
                                     const struct fl_hks_blob *challenge,
                                     const uint8_t signing_key[32],
                                     uint8_t *out, size_t capacity) {
    uint8_t tbs_body[2048], issuer_der[192], subject_der[192], algorithm[24];
    struct fl_hks_der tbs = {tbs_body, sizeof tbs_body, 0, false};
    uint8_t version[5], serial_content[16];
    uint8_t integer = 2;
    size_t version_size = fl_hks_der_wrap(0x02, &integer, 1, version + 1, sizeof version - 1);
    if (!version_size)
        return 0;
    uint8_t version_explicit[8];
    version_size = fl_hks_der_wrap(0xa0, version + 1, version_size,
                                   version_explicit, sizeof version_explicit);
    fl_hks_der_bytes(&tbs, version_explicit, version_size);
    if (fl_hks_provider_random(serial_content, sizeof serial_content))
        return 0;
    serial_content[0] &= 0x7f;
    serial_content[15] |= 1;
    fl_hks_der_tlv(&tbs, 0x02, serial_content, sizeof serial_content);
    size_t algorithm_size = fl_hks_der_signature_algorithm(algorithm, sizeof algorithm);
    fl_hks_der_bytes(&tbs, algorithm, algorithm_size);
    size_t issuer_size = fl_hks_der_name(issuer, issuer_der, sizeof issuer_der);
    size_t subject_size = fl_hks_der_name(subject, subject_der, sizeof subject_der);
    fl_hks_der_bytes(&tbs, issuer_der, issuer_size);
    uint8_t validity_body[40], validity[48];
    struct fl_hks_der validity_der = {validity_body, sizeof validity_body, 0, false};
    static const char not_before[] = "260101000000Z", not_after[] = "491231235959Z";
    fl_hks_der_tlv(&validity_der, 0x17, not_before, sizeof not_before - 1);
    fl_hks_der_tlv(&validity_der, 0x17, not_after, sizeof not_after - 1);
    size_t validity_size = fl_hks_der_wrap(0x30, validity_body, validity_der.size,
                                           validity, sizeof validity);
    fl_hks_der_bytes(&tbs, validity, validity_size);
    fl_hks_der_bytes(&tbs, subject_der, subject_size);
    uint8_t spki[192];
    size_t spki_size = fl_hks_der_spki(public_key, spki, sizeof spki);
    fl_hks_der_bytes(&tbs, spki, spki_size);
    uint8_t extensions[1536];
    size_t extensions_size = fl_hks_der_extensions(root, challenge, extensions, sizeof extensions);
    fl_hks_der_bytes(&tbs, extensions, extensions_size);
    if (!algorithm_size || !issuer_size || !subject_size || !validity_size || !spki_size ||
        !extensions_size || tbs.failed)
        return 0;
    uint8_t tbs_der[2100];
    size_t tbs_size = fl_hks_der_wrap(0x30, tbs_body, tbs.size, tbs_der, sizeof tbs_der);
    if (!tbs_size)
        return 0;
    uint8_t hash[32], signature[80];
    fl_hks_sha256(tbs_der, tbs_size, hash);
    size_t signature_size = sizeof signature;
    if (fl_hks_p256_sign(signing_key, hash, signature, &signature_size)) {
        fl_hks_clear(hash, sizeof hash);
        return 0;
    }
    uint8_t certificate_body[2300], signature_bits[88];
    struct fl_hks_der cert = {certificate_body, sizeof certificate_body, 0, false};
    fl_hks_der_bytes(&cert, tbs_der, tbs_size);
    fl_hks_der_bytes(&cert, algorithm, algorithm_size);
    signature_bits[0] = 0;
    memcpy(signature_bits + 1, signature, signature_size);
    fl_hks_der_tlv(&cert, 0x03, signature_bits, signature_size + 1);
    size_t result = cert.failed ? 0 : fl_hks_der_wrap(0x30, certificate_body, cert.size, out, capacity);
    fl_hks_clear(hash, sizeof hash);
    fl_hks_clear(signature, sizeof signature);
    fl_hks_clear(signature_bits, sizeof signature_bits);
    return result;
}

static TEEC_Result fl_hks_attestation_root(uint8_t private_key[32], uint8_t public_key[65]) {
    TEEC_Result rc = fl_hks_root_init();
    if (rc)
        return rc;
    static const char label[] = "libflinux independent software attestation root v1";
    for (uint8_t counter = 0; counter != 255; ++counter) {
        uint8_t info[sizeof label + 1];
        memcpy(info, label, sizeof label - 1);
        info[sizeof label - 1] = counter;
        if (fl_hks_hkdf_sha256(NULL, 0, fl_hks_installation.seed, 64,
                               info, sizeof label, private_key, 32))
            return TEEC_ERROR_SECURITY;
        if (!fl_hks_p256_public(private_key, public_key))
            return TEEC_SUCCESS;
    }
    return TEEC_ERROR_SECURITY;
}

static TEEC_Result fl_hks_attest(const struct fl_hks_key *key,
                                 const struct fl_hks_paramset *params,
                                 TEEC_TempMemoryReference *out) {
    if (key->algorithm != FL_HKS_ALG_ECC || key->public_only || !out)
        return TEEC_ERROR_NOT_SUPPORTED;
    const struct fl_hks_param *challenge_param = NULL;
    TEEC_Result challenge_rc = fl_hks_find_unique(params, FL_HKS_TAG_ATTESTATION_CHALLENGE,
                                                  &challenge_param);
    if (challenge_rc)
        return challenge_rc;
    if (!challenge_param || fl_hks_tag_type(challenge_param->tag) != 5 ||
        !challenge_param->blob.data || !challenge_param->blob.size ||
        challenge_param->blob.size > 1024)
        return TEEC_ERROR_BAD_PARAMETERS;
    const struct fl_huks_provider *provider = fl_hks_provider();
    if (provider->attest)
        return provider->attest(provider->ctx, key->public_key, params, out);
    uint8_t root_private[32], root_public[65], leaf[2400], root[2048];
    static const char root_name[] = "libflinux independent software installation attestation root";
    static const char leaf_name[] = "libflinux software HUKS key attestation";
    TEEC_Result rc = fl_hks_attestation_root(root_private, root_public);
    if (rc)
        return rc;
    size_t root_size = fl_hks_der_certificate(root_name, root_name, root_public, true, NULL,
                                              root_private, root, sizeof root);
    size_t leaf_size = fl_hks_der_certificate(root_name, leaf_name, key->public_key, false,
                                              &challenge_param->blob, root_private, leaf, sizeof leaf);
    fl_hks_clear(root_private, sizeof root_private);
    if (!root_size || !leaf_size) {
        fl_hks_clear(root, sizeof root);
        fl_hks_clear(leaf, sizeof leaf);
        return TEEC_ERROR_SECURITY;
    }
    size_t leaf_padded = (leaf_size + 3) & ~(size_t)3;
    size_t root_padded = (root_size + 3) & ~(size_t)3;
    size_t needed = 8 + leaf_padded + 4 + root_padded;
    if (out->size < needed) {
        out->size = (uint32_t)needed;
        return TEEC_ERROR_SHORT_BUFFER;
    }
    uint8_t *chain = malloc(needed);
    if (!chain) {
        fl_hks_clear(root, sizeof root);
        fl_hks_clear(leaf, sizeof leaf);
        return TEEC_ERROR_OUT_OF_MEMORY;
    }
    memset(chain, 0, needed);
    fl_hks_write32(chain, 2);
    fl_hks_write32(chain + 4, (uint32_t)leaf_size);
    memcpy(chain + 8, leaf, leaf_size);
    size_t offset = 8 + leaf_padded;
    fl_hks_write32(chain + offset, (uint32_t)root_size);
    memcpy(chain + offset + 4, root, root_size);
    rc = fl_hks_output(out, chain, needed);
    fl_hks_clear(chain, needed);
    free(chain);
    fl_hks_clear(root, sizeof root);
    fl_hks_clear(leaf, sizeof leaf);
    return rc;
}
