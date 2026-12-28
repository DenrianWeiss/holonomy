// SPDX-License-Identifier: GPL-2.0-only
#include "dev_signer.h"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdlib.h>

struct dev_key {
    EVP_PKEY *key;
    X509_STORE *trust;
};

static void destroy(void *handle) {
    struct dev_key *dev = handle;
    EVP_PKEY_free(dev->key);
    X509_STORE_free(dev->trust);
    free(dev);
}

static X509 *decode(const unsigned char *der, size_t length) {
    if (!der || !length || length > 4096)
        return NULL;
    const unsigned char *p = der;
    X509 *cert = d2i_X509(NULL, &p, (long)length);
    if (cert && p != der + length) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

static int validate(void *handle, const unsigned char *der, size_t size) {
    struct dev_key *dev = handle;
    X509 *leaf = decode(der, size);
    if (!leaf)
        return -EINVAL;
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int ok = ctx && X509_check_ca(leaf) == 0 &&
             (X509_get_extension_flags(leaf) & EXFLAG_KUSAGE) &&
             (X509_get_key_usage(leaf) & KU_DIGITAL_SIGNATURE) &&
             (X509_get_extension_flags(leaf) & EXFLAG_XKUSAGE) &&
             (X509_get_extended_key_usage(leaf) & XKU_CODE_SIGN) &&
             X509_check_private_key(leaf, dev->key) == 1 &&
             X509_STORE_CTX_init(ctx, dev->trust, leaf, NULL) == 1;
    if (ok) {
        X509_VERIFY_PARAM_set_auth_level(X509_STORE_CTX_get0_param(ctx), 2);
        ok = X509_verify_cert(ctx) == 1;
    }
    X509_STORE_CTX_free(ctx);
    X509_free(leaf);
    return ok ? 0 : -EACCES;
}

static int sign_bytes(void *handle, const unsigned char *data, size_t length,
                      unsigned char *signature, size_t *capacity) {
    struct dev_key *dev = handle;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        return -ENOMEM;
    size_t needed = 0;
    int rc = -EIO;
    if (EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, dev->key) == 1 &&
        EVP_DigestSign(ctx, NULL, &needed, data, length) == 1) {
        if (!signature || *capacity < needed) {
            *capacity = needed;
            rc = -ENOSPC;
        } else if (EVP_DigestSign(ctx, signature, capacity, data, length) == 1) {
            rc = 0;
        }
    }
    EVP_MD_CTX_free(ctx);
    return rc;
}

int fl_dev_signer_create(const unsigned char *issuer, size_t issuer_len,
                         struct fl_local_signer *out, unsigned char *csr, size_t *capacity) {
    if (!out || out->handle || !capacity)
        return -EINVAL;
    X509 *ca = decode(issuer, issuer_len);
    if (!ca)
        return -EINVAL;
    struct dev_key *dev = calloc(1, sizeof *dev);
    X509_REQ *req = X509_REQ_new();
    int rc = -ENOMEM;
    if (!dev || !req || !(dev->trust = X509_STORE_new()))
        goto done;
    rc = -EACCES;
    if (X509_check_ca(ca) != 1 || !(X509_get_extension_flags(ca) & EXFLAG_KUSAGE) ||
        !(X509_get_key_usage(ca) & KU_KEY_CERT_SIGN) || X509_self_signed(ca, 1) != 1 ||
        X509_cmp_current_time(X509_get0_notBefore(ca)) != -1 ||
        X509_cmp_current_time(X509_get0_notAfter(ca)) != 1 ||
        X509_STORE_set_flags(dev->trust, X509_V_FLAG_CHECK_SS_SIGNATURE | X509_V_FLAG_X509_STRICT) != 1 ||
        X509_STORE_add_cert(dev->trust, ca) != 1)
        goto done;
    rc = -EIO;
    dev->key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    if (!dev->key || X509_REQ_set_version(req, 0) != 1 ||
        X509_NAME_add_entry_by_txt(X509_REQ_get_subject_name(req), "CN", MBSTRING_ASC,
            (const unsigned char *)"Libflinux local development key", -1, -1, 0) != 1 ||
        X509_REQ_set_pubkey(req, dev->key) != 1 || X509_REQ_sign(req, dev->key, EVP_sha256()) <= 0)
        goto done;
    int n = i2d_X509_REQ(req, NULL);
    if (n <= 0)
        goto done;
    if (!csr || *capacity < (size_t)n) {
        // Re-creating an EC request can produce a slightly different DER length.
        *capacity = 4096;
        rc = -ENOSPC;
        goto done;
    }
    if (i2d_X509_REQ(req, &csr) != n)
        goto done;
    *capacity = (size_t)n;
    *out = (struct fl_local_signer){dev, validate, sign_bytes, destroy};
    rc = 0;
done:
    if (dev && rc)
        destroy(dev);
    X509_REQ_free(req);
    X509_free(ca);
    return rc;
}
