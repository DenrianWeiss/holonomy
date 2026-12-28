// SPDX-License-Identifier: GPL-2.0-only
#include "../software.h"

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>

static uint32_t rsa_r32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void rsa_w32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

bool fl_hks_rsa_bits_valid(uint32_t bits) {
    return bits == 2048 || bits == 3072 || bits == 4096;
}

int fl_hks_rsa_material_check(const uint8_t *m, size_t size, uint32_t bits, bool public_only) {
    if (!m || size < 20 || !fl_hks_rsa_bits_valid(bits))
        return -1;
    if (rsa_r32(m) != FL_HKS_ALG_RSA || rsa_r32(m + 4) != bits)
        return -1;
    uint32_t nl = rsa_r32(m + 8), el = rsa_r32(m + 12), dl = rsa_r32(m + 16);
    size_t off = 20;
    if (!nl || !el || nl > size - off)
        return -1;
    off += nl;
    if (el > size - off)
        return -1;
    off += el;
    if (dl > size - off)
        return -1;
    off += dl;
    if (off != size)
        return -1;
    const uint8_t *n = m + 20, *e = n + nl, *d = e + el;
    if (n[0] < 0x80 || nl != bits / 8)
        return -1;
    if (!(n[nl - 1] & 1) || !(e[el - 1] & 1) || (el == 1 && e[0] < 3) || el > nl)
        return -1;
    if (public_only != (dl == 0))
        return -1;
    if (dl && (d[0] == 0 || dl > nl))
        return -1;
    return 0;
}

// HUKS persists n, e and optionally d, without the CRT factors.
static RSA *fl_hks_rsa_load(const uint8_t *m, size_t size, uint32_t bits,
                            bool public_only, bool need_private) {
    if ((need_private && public_only) || fl_hks_rsa_material_check(m, size, bits, public_only))
        return NULL;
    size_t nl = rsa_r32(m + 8), el = rsa_r32(m + 12), dl = rsa_r32(m + 16);
    BIGNUM *n = BN_bin2bn(m + 20, nl, NULL);
    BIGNUM *e = BN_bin2bn(m + 20 + nl, el, NULL);
    BIGNUM *d = need_private ? BN_bin2bn(m + 20 + nl + el, dl, NULL) : NULL;
    RSA *rsa = NULL;
    if (n && e && (!need_private || d))
        rsa = need_private ? RSA_new_private_key_no_crt(n, e, d) : RSA_new_public_key(n, e);
    BN_clear_free(d);
    BN_free(e);
    BN_free(n);
    return rsa;
}

static TEEC_Result rsa_check_pss_salt_type(const struct fl_hks_paramset *params) {
    const struct fl_hks_param *p = NULL;
    TEEC_Result rc = fl_hks_find_unique(params, FL_HKS_TAG_RSA_PSS_SALT_LEN_TYPE, &p);
    if (rc)
        return rc;
    if (!p)
        return TEEC_SUCCESS;
    if (fl_hks_tag_type(p->tag) != 2)
        return TEEC_ERROR_BAD_PARAMETERS;
    // Only OH_HUKS_RSA_PSS_SALT_LEN_DIGEST (0) is supported.
    return p->uint32_param == 0 ? TEEC_SUCCESS : TEEC_ERROR_NOT_SUPPORTED;
}

TEEC_Result fl_hks_rsa_crypt(const struct fl_hks_key *key,
                             const struct fl_hks_blob *input, TEEC_TempMemoryReference *out,
                             bool encrypt) {
    if (!key || key->algorithm != FL_HKS_ALG_RSA || !fl_hks_rsa_bits_valid(key->key_size) ||
        !input || (input->size && !input->data) || !out)
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t k = key->key_size / 8;
    if (!encrypt && key->public_only)
        return TEEC_ERROR_NOT_SUPPORTED;
    int padding;
    size_t overhead;
    switch (key->padding) {
    case FL_HKS_PADDING_OAEP:
        if (key->digest != FL_HKS_DIGEST_SHA256)
            return TEEC_ERROR_NOT_SUPPORTED;
        padding = RSA_PKCS1_OAEP_PADDING;
        overhead = 2 * SHA256_DIGEST_LENGTH + 2;
        break;
    case FL_HKS_PADDING_PKCS1_V1_5:
        padding = RSA_PKCS1_PADDING;
        overhead = 11;
        break;
    case FL_HKS_PADDING_NONE:
        padding = RSA_NO_PADDING;
        overhead = 0;
        break;
    default:
        return TEEC_ERROR_NOT_SUPPORTED;
    }
    if (encrypt ? input->size > k - overhead : input->size != k)
        return TEEC_ERROR_BAD_PARAMETERS;

    uint8_t result[FL_HKS_MAX_RSA_BYTES], raw[FL_HKS_MAX_RSA_BYTES] = {0};
    const uint8_t *src = input->data ? input->data : raw;
    size_t len = input->size, written = sizeof result;
    if (encrypt && padding == RSA_NO_PADDING) {
        // HUKS accepts short unsigned big-endian integers.
        if (len)
            memcpy(raw + k - len, src, len);
        src = raw;
        len = k;
    }
    TEEC_Result rc = TEEC_ERROR_SECURITY;
    RSA *rsa = fl_hks_rsa_load(key->material, key->material_size, key->key_size,
                               key->public_only, !encrypt);
    EVP_PKEY *pkey = EVP_PKEY_new();
    EVP_PKEY_CTX *ctx = NULL;
    if (!rsa || !pkey || !EVP_PKEY_set1_RSA(pkey, rsa))
        goto done;
    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx || !(encrypt ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx)) ||
        !EVP_PKEY_CTX_set_rsa_padding(ctx, padding))
        goto done;
    if (padding == RSA_PKCS1_OAEP_PADDING &&
        (!EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) ||
         !EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256())))
        goto done;
    if (encrypt ? EVP_PKEY_encrypt(ctx, result, &written, src, len) :
                  EVP_PKEY_decrypt(ctx, result, &written, src, len))
        rc = fl_hks_output(out, result, written);
    else if (padding == RSA_NO_PADDING)
        rc = TEEC_ERROR_BAD_PARAMETERS;
done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    RSA_free(rsa);
    fl_hks_clear(raw, sizeof raw);
    fl_hks_clear(result, sizeof result);
    if (rc)
        ERR_clear_error();
    return rc;
}

TEEC_Result fl_hks_rsa_sign_verify_data(const struct fl_hks_key *key,
                                        const struct fl_hks_paramset *params,
                                        const struct fl_hks_blob *data,
                                        const struct fl_hks_blob *signature,
                                        TEEC_TempMemoryReference *out, bool sign) {
    if (!key || key->algorithm != FL_HKS_ALG_RSA || !fl_hks_rsa_bits_valid(key->key_size) ||
        !data || (data->size && !data->data) || !params)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (key->digest != FL_HKS_DIGEST_SHA256 ||
        (key->padding != FL_HKS_PADDING_PKCS1_V1_5 && key->padding != FL_HKS_PADDING_PSS))
        return TEEC_ERROR_NOT_SUPPORTED;
    TEEC_Result rc;
    if (key->padding == FL_HKS_PADDING_PSS) {
        rc = rsa_check_pss_salt_type(params);
        if (rc)
            return rc;
    }
    size_t k = key->key_size / 8;
    if (sign && key->public_only)
        return TEEC_ERROR_NOT_SUPPORTED;
    if (sign ? !out : (!signature || (signature->size && !signature->data)))
        return TEEC_ERROR_BAD_PARAMETERS;
    if (!sign && signature->size != k)
        return TEEC_ERROR_SECURITY;
    RSA *rsa = fl_hks_rsa_load(key->material, key->material_size, key->key_size,
                               key->public_only, sign);
    uint8_t hash[SHA256_DIGEST_LENGTH], sig[FL_HKS_MAX_RSA_BYTES];
    rc = TEEC_ERROR_SECURITY;
    if (!rsa)
        goto done;
    fl_hks_sha256(data->data, data->size, hash);
    bool pss = key->padding == FL_HKS_PADDING_PSS;
    if (sign) {
        size_t len = 0;
        if (pss) {
            if (!RSA_sign_pss_mgf1(rsa, &len, sig, sizeof sig, hash, sizeof hash,
                                    EVP_sha256(), EVP_sha256(), -1))
                goto done;
        } else {
            unsigned n = 0;
            if (!RSA_sign(NID_sha256, hash, sizeof hash, sig, &n, rsa))
                goto done;
            len = n;
        }
        rc = fl_hks_output(out, sig, len);
    } else {
        // Legacy PSS signatures may have a different salt length.
        int valid = pss ? RSA_verify_pss_mgf1(rsa, hash, sizeof hash, EVP_sha256(),
                                              EVP_sha256(), -2, signature->data, k) :
                          RSA_verify(NID_sha256, hash, sizeof hash, signature->data, k, rsa);
        if (valid)
            rc = TEEC_SUCCESS;
    }
done:
    RSA_free(rsa);
    fl_hks_clear(hash, sizeof hash);
    fl_hks_clear(sig, sizeof sig);
    if (rc)
        ERR_clear_error();
    return rc;
}

TEEC_Result fl_hks_rsa_export_public(const struct fl_hks_key *key, TEEC_TempMemoryReference *out) {
    if (!key || key->algorithm != FL_HKS_ALG_RSA ||
        fl_hks_rsa_material_check(key->material, key->material_size, key->key_size, key->public_only) != 0)
        return TEEC_ERROR_BAD_PARAMETERS;
    uint32_t nl = rsa_r32(key->material + 8), el = rsa_r32(key->material + 12);
    uint8_t pub[20 + 2 * FL_HKS_MAX_RSA_BYTES];
    rsa_w32(pub, FL_HKS_ALG_RSA);
    rsa_w32(pub + 4, key->key_size);
    rsa_w32(pub + 8, nl);
    rsa_w32(pub + 12, el);
    rsa_w32(pub + 16, 0);
    memcpy(pub + 20, key->material + 20, nl);
    memcpy(pub + 20 + nl, key->material + 20 + nl, el);
    TEEC_Result rc = fl_hks_output(out, pub, 20 + nl + el);
    fl_hks_clear(pub, sizeof pub);
    return rc;
}

/* Minimal strict DER reader for PKCS#1, PKCS#8 and X.509 SubjectPublicKeyInfo. */
struct rsa_der {
    const uint8_t *p;
    size_t left;
};

static int rsa_der_tlv(struct rsa_der *cur, uint8_t want_tag, const uint8_t **val, size_t *len) {
    if (!cur->left || cur->left < 2)
        return -1;
    const uint8_t *p = cur->p;
    if (want_tag && p[0] != want_tag)
        return -1;
    size_t lval = p[1], hdr = 2;
    if (p[1] & 0x80) {
        unsigned n = p[1] & 0x7f;
        if (n < 1 || n > 4 || cur->left < 2 + n)
            return -1;
        lval = 0;
        for (unsigned i = 0; i < n; ++i)
            lval = (lval << 8) | p[2 + i];
        if (lval < 128)
            return -1;
        hdr = 2 + n;
    }
    if (lval > cur->left - hdr)
        return -1;
    *val = p + hdr;
    *len = lval;
    cur->p = p + hdr + lval;
    cur->left -= hdr + lval;
    return 0;
}

static int rsa_der_seq(const uint8_t *data, size_t size, struct rsa_der *body) {
    if (!data || !size)
        return -1;
    struct rsa_der cur = {data, size};
    const uint8_t *val;
    size_t len;
    if (rsa_der_tlv(&cur, 0x30, &val, &len) || cur.left)
        return -1;
    body->p = val;
    body->left = len;
    return 0;
}

static int rsa_der_int(struct rsa_der *seq, const uint8_t **bytes, size_t *len) {
    const uint8_t *val;
    size_t vlen;
    if (rsa_der_tlv(seq, 0x02, &val, &vlen) || !vlen || (val[0] & 0x80))
        return -1;
    while (vlen > 1 && val[0] == 0) {
        ++val;
        --vlen;
    }
    if (vlen == 1 && val[0] == 0)
        return -1;
    *bytes = val;
    *len = vlen;
    return 0;
}

static int rsa_der_version0(struct rsa_der *seq) {
    const uint8_t *val;
    size_t vlen;
    return rsa_der_tlv(seq, 0x02, &val, &vlen) || vlen != 1 || val[0] != 0 ? -1 : 0;
}

static int rsa_der_alg_rsa(struct rsa_der *seq) {
    static const uint8_t oid_rsa[9] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
    const uint8_t *alg_body, *oid;
    size_t alg_len, oid_len;
    if (rsa_der_tlv(seq, 0x30, &alg_body, &alg_len))
        return -1;
    struct rsa_der alg = {alg_body, alg_len};
    if (rsa_der_tlv(&alg, 0x06, &oid, &oid_len) || oid_len != sizeof oid_rsa ||
        memcmp(oid, oid_rsa, sizeof oid_rsa))
        return -1;
    if (alg.left) {
        const uint8_t *null_val;
        size_t null_len;
        if (rsa_der_tlv(&alg, 0x05, &null_val, &null_len) || null_len)
            return -1;
    }
    return alg.left ? -1 : 0;
}

static int rsa_der_pkcs1_pub(const uint8_t *data, size_t size,
                             const uint8_t **n, size_t *nl, const uint8_t **e, size_t *el) {
    struct rsa_der seq;
    if (rsa_der_seq(data, size, &seq) || rsa_der_int(&seq, n, nl) || rsa_der_int(&seq, e, el) ||
        seq.left)
        return -1;
    return 0;
}

static int rsa_der_spki_pub(const uint8_t *data, size_t size,
                            const uint8_t **n, size_t *nl, const uint8_t **e, size_t *el) {
    struct rsa_der seq;
    if (rsa_der_seq(data, size, &seq) || rsa_der_alg_rsa(&seq))
        return -1;
    const uint8_t *bits;
    size_t bits_len;
    if (rsa_der_tlv(&seq, 0x03, &bits, &bits_len) || seq.left || bits_len < 2 || bits[0] != 0)
        return -1;
    return rsa_der_pkcs1_pub(bits + 1, bits_len - 1, n, nl, e, el);
}

static int rsa_der_pkcs1_priv(const uint8_t *data, size_t size,
                              const uint8_t **n, size_t *nl, const uint8_t **e, size_t *el,
                              const uint8_t **d, size_t *dl) {
    struct rsa_der seq;
    if (rsa_der_seq(data, size, &seq) || rsa_der_version0(&seq) ||
        rsa_der_int(&seq, n, nl) || rsa_der_int(&seq, e, el) || rsa_der_int(&seq, d, dl))
        return -1;
    // Remaining RSAPrivateKey CRT factors, if present, must be well-formed INTEGERs.
    while (seq.left) {
        const uint8_t *val;
        size_t vlen;
        if (rsa_der_tlv(&seq, 0x02, &val, &vlen) || !vlen)
            return -1;
    }
    return 0;
}

static int rsa_der_pkcs8_priv(const uint8_t *data, size_t size,
                              const uint8_t **n, size_t *nl, const uint8_t **e, size_t *el,
                              const uint8_t **d, size_t *dl) {
    struct rsa_der seq;
    if (rsa_der_seq(data, size, &seq) || rsa_der_version0(&seq) || rsa_der_alg_rsa(&seq))
        return -1;
    const uint8_t *oct;
    size_t oct_len;
    if (rsa_der_tlv(&seq, 0x04, &oct, &oct_len) || seq.left || !oct_len)
        return -1;
    return rsa_der_pkcs1_priv(oct, oct_len, n, nl, e, el, d, dl);
}

static void rsa_strip_zeros(const uint8_t **p, size_t *len) {
    while (*len > 1 && (*p)[0] == 0) {
        ++*p;
        --*len;
    }
}

TEEC_Result fl_hks_rsa_import_material(const struct fl_hks_blob *input, uint32_t key_size,
                                      uint32_t import_type, uint8_t *material,
                                      size_t *material_size) {
    if (!input || !input->data || !input->size || !material || !material_size ||
        !fl_hks_rsa_bits_valid(key_size) || import_type > 2)
        return TEEC_ERROR_BAD_PARAMETERS;
    const uint8_t *n = NULL, *e = NULL, *d = NULL;
    size_t nl = 0, el = 0, dl = 0;
    bool ok = false;

    if (input->size >= 20 && rsa_r32(input->data) == FL_HKS_ALG_RSA) {
        uint32_t bits = rsa_r32(input->data + 4);
        uint32_t hn = rsa_r32(input->data + 8), he = rsa_r32(input->data + 12),
                 hd = rsa_r32(input->data + 16);
        size_t off = 20;
        if (bits != key_size || !hn || !he || hn > input->size - off)
            return TEEC_ERROR_BAD_PARAMETERS;
        off += hn;
        if (he > input->size - off)
            return TEEC_ERROR_BAD_PARAMETERS;
        off += he;
        if (hd > input->size - off)
            return TEEC_ERROR_BAD_PARAMETERS;
        off += hd;
        if (off != input->size)
            return TEEC_ERROR_BAD_PARAMETERS;
        n = input->data + 20;
        nl = hn;
        e = n + hn;
        el = he;
        d = e + he;
        dl = hd;
        rsa_strip_zeros(&n, &nl);
        rsa_strip_zeros(&e, &el);
        if (dl) {
            rsa_strip_zeros(&d, &dl);
        } else {
            d = NULL;
        }
        ok = true;
    } else {
        if (input->data[0] != 0x30)
            return TEEC_ERROR_NOT_SUPPORTED;
        if (import_type == 0) {
            ok = rsa_der_pkcs1_pub(input->data, input->size, &n, &nl, &e, &el) == 0 ||
                 rsa_der_spki_pub(input->data, input->size, &n, &nl, &e, &el) == 0;
        } else {
            ok = rsa_der_pkcs1_priv(input->data, input->size, &n, &nl, &e, &el, &d, &dl) == 0 ||
                 rsa_der_pkcs8_priv(input->data, input->size, &n, &nl, &e, &el, &d, &dl) == 0;
        }
        if (!ok)
            return TEEC_ERROR_BAD_PARAMETERS;
    }

    bool has_d = d != NULL && dl != 0;
    if (!ok || (import_type == 0 && has_d) || (import_type != 0 && !has_d) ||
        nl != key_size / 8 || n[0] < 0x80 || !(n[nl - 1] & 1) ||
        !el || !(e[el - 1] & 1) || (el == 1 && e[0] < 3) || el > nl)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (has_d && (dl > nl || !d[0]))
        return TEEC_ERROR_BAD_PARAMETERS;
    size_t ms = 20 + nl + el + (has_d ? dl : 0);
    if (ms > FL_HKS_MAX_MATERIAL)
        return TEEC_ERROR_BAD_PARAMETERS;

    rsa_w32(material, FL_HKS_ALG_RSA);
    rsa_w32(material + 4, key_size);
    rsa_w32(material + 8, (uint32_t)nl);
    rsa_w32(material + 12, (uint32_t)el);
    rsa_w32(material + 16, (uint32_t)(has_d ? dl : 0));
    memcpy(material + 20, n, nl);
    memcpy(material + 20 + nl, e, el);
    if (has_d)
        memcpy(material + 20 + nl + el, d, dl);
    *material_size = ms;
    RSA *rsa = fl_hks_rsa_load(material, ms, key_size, !has_d, has_d);
    bool valid = rsa != NULL;
    if (valid && has_d) {
        // Check the imported pair even when the wire format omits CRT factors.
        uint8_t digest[SHA256_DIGEST_LENGTH] = {0}, sig[FL_HKS_MAX_RSA_BYTES];
        unsigned len = 0;
        valid = RSA_sign(NID_sha256, digest, sizeof digest, sig, &len, rsa) &&
                RSA_verify(NID_sha256, digest, sizeof digest, sig, len, rsa);
        fl_hks_clear(sig, sizeof sig);
    }
    RSA_free(rsa);
    if (!valid) {
        ERR_clear_error();
        fl_hks_clear(material, ms);
        *material_size = 0;
        return TEEC_ERROR_BAD_PARAMETERS;
    }
    return TEEC_SUCCESS;
}
