// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// ARM64 HarmonyOS 7.0 libhmsrv_fs/include/vfs_dev_codesign.h.
// These are guest addresses. They must never be forwarded to the kernel.
enum {
    FL_CERT_ADD = 0x40406b01u, FL_CERT_REMOVE = 0x40406b02u,
    FL_CERT_ACTIVATE = 0x40106b10u, FL_CERT_DEACTIVATE = 0x40106b11u,
};
struct fl_cert_toggle {
    uint64_t cert;
    uint32_t length;
    uint8_t afu, local;
};
struct fl_cert_chain {
    uint32_t signing_length, issuer_length;
    uint64_t signing, issuer;
    uint32_t depth, type;
    uint64_t appid;
    uint32_t appid_length, cert_length;
    uint64_t cert;
    uint8_t reserved[8];
};
_Static_assert(sizeof(struct fl_cert_toggle) == 16 && offsetof(struct fl_cert_toggle, afu) == 12,
               "cert_toggle_info_s");
_Static_assert(sizeof(struct fl_cert_chain) == 64 && offsetof(struct fl_cert_chain, cert) == 48,
               "cert_chain_info_s");
struct fl_cert_meta {
    // A normalized copy, never retain a guest pointer after decoding.
    union {
        unsigned char der[4096];
        struct { char subject[2049], issuer[2049]; } rule;
    } body;
    uint32_t length, type, depth;
    uint8_t afu, local, chain;
};
typedef int (*fl_cert_copy)(void *, uintptr_t, size_t);

static inline int fl_cert_decode(unsigned cmd, uintptr_t arg, fl_cert_copy copy,
                                 struct fl_cert_meta *meta) {
    *meta = (struct fl_cert_meta){0};
    if (cmd == FL_CERT_ACTIVATE || cmd == FL_CERT_DEACTIVATE) {
        struct fl_cert_toggle t;
        if (copy(&t, arg, sizeof t))
            return -EFAULT;
        if (t.afu > 1 || t.local > 1 || !t.length)
            return -EINVAL;
        if (!t.cert)
            return -EFAULT;
        if (t.length > sizeof meta->body.der)
            return -EMSGSIZE;
        if (copy(meta->body.der, t.cert, t.length))
            return -EFAULT;
        meta->length = t.length;
        meta->afu = t.afu;
        meta->local = t.local;
        return 0;
    }
    if (cmd == FL_CERT_ADD || cmd == FL_CERT_REMOVE) {
        struct fl_cert_chain c;
        if (copy(&c, arg, sizeof c))
            return -EFAULT;
        if (memcmp(c.reserved, (uint8_t[8]){0}, sizeof c.reserved))
            return -EINVAL;
        if ((c.signing_length && !c.signing) || (c.issuer_length && !c.issuer) ||
            (c.appid_length && !c.appid) || (c.cert_length && !c.cert))
            return -EFAULT;
        if (!c.signing_length || !c.issuer_length || c.depth > 3 ||
            c.signing_length > 2048 || c.issuer_length > 2048)
            return -EINVAL;
        // Do not silently drop HarmonyOS-only extensions when adapting
        // the OpenHarmony chain ABI, whose last 32 bytes are reserved.
        // Zero-length extensions have no payload even if the client
        // supplied an empty string's address. Never access such pointers.
        if (c.appid_length || c.cert_length)
            return -EOPNOTSUPP;
        char *subject = meta->body.rule.subject;
        char *issuer = meta->body.rule.issuer;
        if (copy(subject, c.signing, c.signing_length) ||
            copy(issuer, c.issuer, c.issuer_length))
            return -EFAULT;
        if (!*subject || !*issuer || memchr(subject, 0, c.signing_length - 1) ||
            memchr(issuer, 0, c.issuer_length - 1))
            return -EINVAL;
        meta->chain = 1;
        meta->length = c.cert_length;
        meta->depth = c.depth;
        meta->type = c.type;
        return 0;
    }
    return -ENOTTY;
}

// Compare DER against one named public certificate in the immutable OTA
// catalogue. No chain construction, key import or trust decision here.
// Accept only the flat, unescaped subject and PEM form used in this OTA.
static inline int fl_cert_match(const unsigned char *json, size_t n,
                                const unsigned char *der, size_t size) {
    static const char subject[] =
        "\"C=CN, O=Huawei, OU=Huawei CBG, CN=Huawei CBG Root CA G2\"";
    static const char begin[] = "\"-----BEGIN CERTIFICATE-----\\n";
    static const char end[] = "-----END CERTIFICATE-----";
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!json || !der || !size || size > 4096 || n > 65536 || n < sizeof subject)
        return 0;
    size_t cursor = 0;
    for (size_t j = 0; j <= n - (sizeof subject - 1); ++j) {
        if (!memcmp(json + j, subject, sizeof subject - 1)) {
            if (cursor)
                return 0;
            cursor = j + sizeof subject - 1;
        }
    }
    if (!cursor)
        return 0;
    while (cursor < n && (json[cursor] == ' ' || json[cursor] == '\t'))
        cursor++;
    if (cursor >= n || json[cursor++] != ':')
        return 0;
    while (cursor < n && (json[cursor] == ' ' || json[cursor] == '\t'))
        cursor++;
    if (n - cursor < sizeof begin - 1 || memcmp(json + cursor, begin, sizeof begin - 1))
        return 0;
    cursor += sizeof begin - 1;
    for (size_t i = 0; i < size; i += 3) {
        if (i && i % 48 == 0) {
            if (n - cursor < 2 || memcmp(json + cursor, "\\n", 2))
                return 0;
            cursor += 2;
        }
        uint32_t word = (uint32_t)der[i] << 16;
        if (i + 1 < size)
            word |= (uint32_t)der[i + 1] << 8;
        if (i + 2 < size)
            word |= der[i + 2];
        char encoded[4] = {alphabet[word >> 18], alphabet[(word >> 12) & 63],
                           i + 1 < size ? alphabet[(word >> 6) & 63] : '=',
                           i + 2 < size ? alphabet[word & 63] : '='};
        if (n - cursor < 4 || memcmp(json + cursor, encoded, 4))
            return 0;
        cursor += 4;
    }
    if (n - cursor < 2 || memcmp(json + cursor, "\\n", 2))
        return 0;
    cursor += 2;
    if (n - cursor < sizeof end - 1 || memcmp(json + cursor, end, sizeof end - 1))
        return 0;
    cursor += sizeof end - 1;
    if (n - cursor >= 2 && !memcmp(json + cursor, "\\n", 2))
        cursor += 2;
    return cursor < n && json[cursor] == '"';
}
